#!/usr/bin/env python3
"""Limnium scale and performance benchmark suite (#304).

Expands the #15 vault benchmark with realistic corpora, metadata-heavy
million-file trees, incremental-transfer accounting, restore/verify/prune
timings, peak RSS, and a clearly-labelled petabyte projection derived from
measured rates.

Every number in the JSON output is an actual measurement unless it sits
under `petabyte_projection` (which records its measured inputs and
formula) — nothing is fabricated. Corpora are deterministic (fixed seeds)
and sized through environment variables so PR smoke runs and nightly full
runs use the same generators.

Environment:
  BENCH_SCALE_CASES          comma list (default: source,media,archives,databases,vmdisk,million)
  BENCH_SOURCE_FILES         source-tree file count (default 2000)
  BENCH_MEDIA_MB             media corpus MiB (default 64)
  BENCH_ARCHIVES_MB          archives corpus MiB (default 64)
  BENCH_DATABASES_MB         databases corpus MiB (default 32)
  BENCH_VMDISK_MB            VM disk image MiB (default 64)
  BENCH_MILLION_FILES        small-file tree count (default 1000000)
  BENCH_MILLION_MUTATE       files changed per million-tree mutation round (default 1000)
  BENCH_MILLION_ROUNDS       incremental rounds for the million tree (default 2)
  BENCH_SCALE_ROUNDS         timed rounds per case (default 1)
  BENCH_PETABYTE_SIM_BYTES   simulated vault bytes (default 1 PiB)
  BENCH_SCALE_JSON_OUT       JSON output path (default $BENCH_OUT_DIR/bench_scale_results.json)
  BENCH_SCALE_REPORT_NAME    markdown report name (default bench_scale.md)

Output: JSON (`kind: limnium-scale-bench`) + markdown report, printed and
appended to `$GITHUB_STEP_SUMMARY`.
"""

import json
import math
import os
import platform
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import zlib

limnium = shutil.which("limnium") or os.path.join(
    os.getcwd(), "target", "release", "limnium"
)
MB = 1024 * 1024
RSS_SCALE = 1 if platform.system() == "Darwin" else 1024
CASES = [
    name.strip()
    for name in os.environ.get(
        "BENCH_SCALE_CASES", "source,media,archives,databases,vmdisk,million"
    ).split(",")
    if name.strip()
]
SOURCE_FILES = int(os.environ.get("BENCH_SOURCE_FILES", "2000"))
MEDIA_MB = int(os.environ.get("BENCH_MEDIA_MB", "64"))
ARCHIVES_MB = int(os.environ.get("BENCH_ARCHIVES_MB", "64"))
DATABASES_MB = int(os.environ.get("BENCH_DATABASES_MB", "32"))
VMDISK_MB = int(os.environ.get("BENCH_VMDISK_MB", "64"))
MILLION_FILES = int(os.environ.get("BENCH_MILLION_FILES", "1000000"))
MILLION_MUTATE = int(os.environ.get("BENCH_MILLION_MUTATE", "1000"))
MILLION_ROUNDS = int(os.environ.get("BENCH_MILLION_ROUNDS", "2"))
SCALE_ROUNDS = max(1, int(os.environ.get("BENCH_SCALE_ROUNDS", "1")))
PETABYTE_SIM_BYTES = int(os.environ.get("BENCH_PETABYTE_SIM_BYTES", str(1 * 1024**5)))


# ---------------------------------------------------------------------------
# Measurement primitives (same methodology as bench/vault-bench.py)
# ---------------------------------------------------------------------------


def child_cpu():
    try:
        ru = resource.getrusage(resource.RUSAGE_CHILDREN)
        return ru.ru_utime + ru.ru_stime
    except (AttributeError, ValueError):
        return 0.0


def child_peak_rss_bytes():
    try:
        return int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss) * RSS_SCALE
    except (AttributeError, ValueError):
        return 0


class OpResult:
    def __init__(self, wall_s, cpu_s, stdout, stderr, rc):
        self.wall_s = wall_s
        self.cpu_s = cpu_s
        self.stdout = stdout
        self.stderr = stderr
        self.rc = rc


def run_cmd(args, env=None, timeout=14400):
    cpu0 = child_cpu()
    start = time.monotonic()
    proc = subprocess.run(
        args, env=env, capture_output=True, text=True, timeout=timeout
    )
    wall = time.monotonic() - start
    cpu = max(0.0, child_cpu() - cpu0)
    return OpResult(wall, cpu, proc.stdout or "", proc.stderr or "", proc.returncode)


def run_checked(args, env=None, timeout=14400):
    out = run_cmd(args, env=env, timeout=timeout)
    if out.rc != 0:
        detail = (out.stderr or out.stdout).strip().splitlines()
        detail = detail[-1][:240] if detail else f"exit {out.rc}"
        raise RuntimeError(f"`{' '.join(args)}` failed: {detail}")
    return out


def dir_bytes(path):
    if not os.path.exists(path):
        return 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def first_line(text):
    for line in text.strip().splitlines():
        if line.strip():
            return line.strip()
    return ""


def engine_version():
    try:
        text = open(os.path.join(os.getcwd(), "Cargo.lock"), encoding="utf-8").read()
    except OSError:
        return None
    marker = 'name = "limnifs-core"\nversion = "'
    idx = text.find(marker)
    if idx < 0:
        return None
    return text[idx + len(marker) :].split('"', 1)[0]


def hardware_info():
    info = {
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
    }
    try:
        info["load_average"] = [round(v, 2) for v in os.getloadavg()]
    except (AttributeError, OSError):
        pass
    try:
        if platform.system() == "Darwin":
            out = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
            if out.rc == 0 and out.stdout.strip():
                info["cpu_model"] = out.stdout.strip()
        elif platform.system() == "Linux":
            with open("/proc/cpuinfo", encoding="utf-8") as handle:
                for line in handle:
                    if line.lower().startswith("model name"):
                        info["cpu_model"] = line.split(":", 1)[1].strip()
                        break
    except OSError:
        pass
    return info


def deterministic_bytes(n, seed):
    return random.Random(seed).randbytes(n)


def text_blob(n, seed):
    """Compressible deterministic text of exactly n bytes."""
    words = [
        "limnium", "vault", "snapshot", "block", "chunk", "manifest", "restore",
        "verify", "parity", "tier", "dedup", "archive", "stream", "index",
        "token", "record", "segment", "database", "backup", "scale",
    ]
    rng = random.Random(seed)
    parts = []
    size = 0
    while size < n:
        word = f"{words[rng.randrange(len(words))]} {rng.randrange(10**6)} "
        parts.append(word)
        size += len(word)
    return "".join(parts).encode()[:n].ljust(n, b" ")


# ---------------------------------------------------------------------------
# Deterministic corpora
# ---------------------------------------------------------------------------


def seed_source_tree(src, files=SOURCE_FILES):
    os.makedirs(src, exist_ok=True)
    rng = random.Random(4242)
    for i in range(files):
        depth = i % 4
        parts = [f"d{(i // (10**k)) % 10}" for k in range(1, depth + 1)]
        directory = os.path.join(src, *parts) if parts else src
        os.makedirs(directory, exist_ok=True)
        size = 1024 + rng.randrange(32 * 1024)
        ext = ["rs", "py", "c", "h", "md", "json"][i % 6]
        with open(os.path.join(directory, f"file{i:06d}.{ext}"), "wb") as handle:
            handle.write(text_blob(size, 1000 + i))
    return dir_bytes(src)


def seed_media(src, mb=MEDIA_MB):
    os.makedirs(src, exist_ok=True)
    rng = random.Random(5151)
    written = 0
    index = 0
    while written < mb * MB:
        chunk = min(4 * MB, mb * MB - written)
        with open(os.path.join(src, f"media{index:04d}.bin"), "wb") as handle:
            handle.write(rng.randbytes(chunk))
        written += chunk
        index += 1
    return written


def seed_archives(src, mb=ARCHIVES_MB):
    os.makedirs(src, exist_ok=True)
    rng = random.Random(6262)
    written = 0
    index = 0
    while written < mb * MB:
        raw = text_blob(2 * MB, 2000 + index) if index % 2 == 0 else rng.randbytes(2 * MB)
        packed = zlib.compress(raw, 6)
        name = f"archive{index:04d}.gz" if index % 2 == 0 else f"archive{index:04d}.zst"
        with open(os.path.join(src, name), "wb") as handle:
            handle.write(packed)
        written += len(packed)
        index += 1
    return dir_bytes(src)


def seed_databases(src, mb=DATABASES_MB):
    os.makedirs(src, exist_ok=True)
    rng = random.Random(7373)
    generated = 0
    table = 0
    while generated < mb * MB:
        path = os.path.join(src, f"table_{table:03d}.sql")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(f"CREATE TABLE table_{table} (id INT, name TEXT, value INT);\n")
            for row in range(4000):
                handle.write(
                    f"INSERT INTO table_{table} VALUES ({row}, 'row-{rng.randrange(100000)}', {rng.randrange(10**6)});\n"
                )
        generated += os.path.getsize(path)
        table += 1
    return dir_bytes(src)


def seed_vmdisk(src, mb=VMDISK_MB):
    os.makedirs(src, exist_ok=True)
    rng = random.Random(8484)
    path = os.path.join(src, "disk.img")
    block = 1024 * 1024
    written = 0
    with open(path, "wb") as handle:
        while written < mb * block:
            if rng.random() < 0.65:
                handle.write(b"\0" * block)
            else:
                data = bytearray(b"\0" * block)
                for _ in range(16):
                    offset = rng.randrange(0, block - 4096)
                    data[offset : offset + 4096] = rng.randbytes(4096)
                handle.write(bytes(data))
            written += block
    return written


def seed_million_tree(src, files=MILLION_FILES):
    """Metadata-heavy tree: `files` tiny deterministic files in nested
    directories (fan-out 64 x 64 x ... so directory entry sizes stay
    bounded)."""
    os.makedirs(src, exist_ok=True)
    created = 0
    dirs_created = 0
    level = 0
    # Pre-create directory skeleton: 64 dirs per level, 2 levels, leaf dirs
    # filled round-robin.
    leaf_dirs = []
    fan = 64
    if files <= fan * fan:
        for a in range(fan):
            directory = os.path.join(src, f"d{a:02d}")
            os.makedirs(directory, exist_ok=True)
            dirs_created += 1
            leaf_dirs.append(directory)
    else:
        for a in range(fan):
            for b in range(fan):
                directory = os.path.join(src, f"d{a:02d}", f"e{b:02d}")
                os.makedirs(directory, exist_ok=True)
                dirs_created += 1
                leaf_dirs.append(directory)
    per_dir = math.ceil(files / len(leaf_dirs))
    for index in range(files):
        directory = leaf_dirs[index % len(leaf_dirs)]
        payload = f"file {index} payload {index * 7919 % 999983}\n".encode()
        with open(os.path.join(directory, f"f{index:07d}.txt"), "wb") as handle:
            handle.write(payload)
        created += 1
        if index % 200000 == 0 and index:
            # keep RSS/caches honest in the log without slowing the loop
            pass
    return created, dirs_created


def million_path(src, files, index):
    """Deterministic path of file `index` in the million-file tree."""
    if files <= 64 * 64:
        a = index % 64
        return os.path.join(src, f"d{a:02d}", f"f{index:07d}.txt")
    leaf = index % (64 * 64)
    a = leaf // 64
    b = leaf % 64
    return os.path.join(src, f"d{a:02d}", f"e{b:02d}", f"f{index:07d}.txt")


def mutate_million_tree(src, round_idx, changed, files=MILLION_FILES):
    rng = random.Random(9000 + round_idx)
    modified = 0
    added = 0
    for n in range(changed // 2):
        index = rng.randrange(files)
        path = million_path(src, files, index)
        try:
            with open(path, "ab") as handle:
                handle.write(f" mutation-{round_idx}\n".encode())
            modified += 1
        except OSError:
            continue
    base = os.path.dirname(million_path(src, files, 0))
    for index in range(changed - modified):
        path = os.path.join(base, f"new-r{round_idx}-{index:05d}.txt")
        with open(path, "wb") as handle:
            handle.write(f"new file round {round_idx} index {index}\n".encode())
        added += 1
    return modified, added


# ---------------------------------------------------------------------------
# Case measurement
# ---------------------------------------------------------------------------


def measure_case(name, work, seed_fn, mutate_fn, rounds=1):
    """Run the standard workload against one corpus and return a case dict."""
    case = {
        "name": name,
        "rounds": [],
        "measured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    for round_idx in range(rounds):
        src = os.path.join(work, f"{name}-src-{round_idx}")
        files = seed_fn(src)
        vault = os.path.join(work, f"{name}-vault-{round_idx}")
        env = {**os.environ, "LIMNIUM_VAULT": vault}
        before = dir_bytes(vault)
        init = run_checked([limnium, "init"], env=env)
        cold_args = [limnium, "backup", src, "--tag", "cold", "--json"]
        if os.environ.get("BENCH_CHUNK_KB"):
            cold_args.extend(["--chunk-kb", os.environ["BENCH_CHUNK_KB"]])
        if os.environ.get("BENCH_PROFILE"):
            cold_args.extend(["--profile", os.environ["BENCH_PROFILE"]])
        cpu0 = child_cpu()
        r0 = time.monotonic()
        cold = run_checked(cold_args, env=env)
        cold_wall = time.monotonic() - r0
        cold_cpu = max(0.0, child_cpu() - cpu0)
        cold_json = json.loads(cold.stdout)
        stored = dir_bytes(vault)
        logical = cold_json.get("logical_bytes") or dir_bytes(src)
        latest_logical = logical
        latest_files = cold_json.get("regular_files", 0)
        round_result = {
            "cold": {
                "wall_s": cold_wall,
                "cpu_s": cold_cpu,
                "uploaded_bytes": stored - before,
                "stored_bytes": stored,
                "logical_bytes": logical,
                "files": cold_json.get("regular_files", 0),
                "new_drops": cold_json.get("new_drops", 0),
                "new_slabs": cold_json.get("new_slabs", 0),
                "ratio": round(logical / stored, 4) if stored else None,
                "init_wall_s": init.wall_s,
            },
            "incremental": [],
        }
        base_files = None
        for incr in range(1, (MILLION_ROUNDS if name == "million" else 3) + 1):
            mutate_fn(src, incr, base_files)
            before = dir_bytes(vault)
            cpu0 = child_cpu()
            r0 = time.monotonic()
            args = [limnium, "backup", src, "--tag", f"incr{incr}", "--json"]
            if os.environ.get("BENCH_CHUNK_KB"):
                args.extend(["--chunk-kb", os.environ["BENCH_CHUNK_KB"]])
            if os.environ.get("BENCH_PROFILE"):
                args.extend(["--profile", os.environ["BENCH_PROFILE"]])
            out = run_checked(args, env=env)
            wall = time.monotonic() - r0
            cpu = max(0.0, child_cpu() - cpu0)
            after = dir_bytes(vault)
            entry = json.loads(out.stdout)
            latest_logical = entry.get("logical_bytes", latest_logical)
            latest_files = entry.get("regular_files", latest_files)
            round_result["incremental"].append(
                {
                    "round": incr,
                    "wall_s": wall,
                    "cpu_s": cpu,
                    "uploaded_bytes": after - before,
                    "total_bytes": after,
                    "new_drops": entry.get("new_drops", 0),
                }
            )
        round_result["incremental_total_s"] = sum(
            item["wall_s"] for item in round_result["incremental"]
        )
        round_result["incremental_upload_bytes"] = sum(
            item["uploaded_bytes"] for item in round_result["incremental"]
        )
        # Restore latest snapshot (full tree) and verify byte count.
        dest = os.path.join(work, f"{name}-restored-{round_idx}")
        restore = run_checked(
            [limnium, "restore", str(len(round_result["incremental"]) + 1), "--to", dest, "--json"],
            env=env,
        )
        restored_json = json.loads(restore.stdout)
        round_result["restore"] = {
            "wall_s": restore.wall_s,
            "cpu_s": restore.cpu_s,
            "files": restored_json.get("files", 0),
            "bytes": restored_json.get("bytes", 0),
            "matches_source_bytes": restored_json.get("bytes", 0) == latest_logical
                and restored_json.get("files", 0) == latest_files,
        }
        # Single-file restore: first file in the tree.
        target = None
        for root, _dirs, names in os.walk(src):
            for item in names:
                target = os.path.relpath(os.path.join(root, item), src)
                break
            if target:
                break
        if target:
            dest_one = os.path.join(work, f"{name}-one-{round_idx}")
            one = run_checked(
                [limnium, "restore", str(len(round_result["incremental"]) + 1), "--path", target, "--to", dest_one, "--json"],
                env=env,
            )
            round_result["restore_path"] = {
                "path": target,
                "wall_s": one.wall_s,
                "cpu_s": one.cpu_s,
                "bytes": json.loads(one.stdout).get("bytes", 0),
            }
        verify_full = run_checked([limnium, "verify", "--json"], env=env)
        vf = json.loads(verify_full.stdout)
        round_result["verify_full"] = {
            "wall_s": verify_full.wall_s,
            "cpu_s": verify_full.cpu_s,
            "verified": vf.get("verified", 0),
            "failed": len(vf.get("failed", [])) if isinstance(vf.get("failed"), list) else 0,
        }
        sample = max(1, int(vf.get("verified", 0)) // 100)
        verify_sample = run_checked(
            [limnium, "verify", "--sample", str(sample), "--json"], env=env
        )
        round_result["verify_sample"] = {
            "sample": sample,
            "wall_s": verify_sample.wall_s,
            "cpu_s": verify_sample.cpu_s,
        }
        prune = run_checked([limnium, "prune", "--keep-latest", "1", "--json"], env=env)
        pj = json.loads(prune.stdout)
        round_result["prune"] = {
            "wall_s": prune.wall_s,
            "cpu_s": prune.cpu_s,
            "pruned_snapshots": pj.get("pruned_snapshots", 0),
            "reclaimed_bytes": pj.get("reclaimed_bytes", 0),
            "total_bytes": dir_bytes(vault),
        }
        round_result["peak_child_rss_bytes"] = child_peak_rss_bytes()
        # Manifest metadata bytes per file (for the PB projection).
        manifest_dir = os.path.join(vault, "snapshots")
        manifest_bytes = dir_bytes(manifest_dir)
        snapshots = json.loads(run_checked([limnium, "snapshots", "--json"], env=env).stdout)
        if isinstance(snapshots, list):
            snap_count = len(snapshots)
        elif isinstance(snapshots, dict):
            snap_count = len(snapshots.get("snapshots", []))
        else:
            snap_count = 0
        round_result["manifest_bytes"] = manifest_bytes
        round_result["snapshot_count"] = snap_count
        case["rounds"].append(round_result)
        shutil.rmtree(src, ignore_errors=True)
        shutil.rmtree(dest, ignore_errors=True)
    # Aggregate: median for scalar timings.
    case["cold"] = _median_round(
        case["rounds"],
        "cold",
        ["wall_s", "cpu_s", "stored_bytes", "logical_bytes", "files", "new_drops", "new_slabs"],
    )
    stored = case["cold"].get("stored_bytes", 0)
    logical = case["cold"].get("logical_bytes", 0)
    case["cold"]["ratio"] = round(logical / stored, 4) if stored else None
    case["restore"] = _median_round(case["rounds"], "restore", ["wall_s", "cpu_s"])
    case["verify_full"] = _median_round(case["rounds"], "verify_full", ["wall_s", "cpu_s"])
    case["prune"] = _median_round(case["rounds"], "prune", ["wall_s", "cpu_s"])
    case["incremental_total_s"] = _median([r["incremental_total_s"] for r in case["rounds"]])
    case["incremental_upload_bytes"] = _median(
        [r["incremental_upload_bytes"] for r in case["rounds"]]
    )
    case["peak_child_rss_bytes"] = max(
        r.get("peak_child_rss_bytes", 0) for r in case["rounds"]
    )
    return case


def _median(values):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    return ordered[len(ordered) // 2]


def _median_round(rounds, section, fields):
    result = {}
    for field in fields:
        result[field] = _median(
            [r[section].get(field, 0) for r in rounds if section in r]
        )
    if rounds and section in rounds[0]:
        for key, value in rounds[0][section].items():
            if key not in result and not isinstance(value, (int, float)):
                result[key] = value
    return result


# ---------------------------------------------------------------------------
# Petabyte projection
# ---------------------------------------------------------------------------


def petabyte_projection(cases, sim_bytes):
    """Derive projections from measured rates only; every formula and
    input is recorded so the result can never be mistaken for a
    measurement."""
    by_name = {case["name"]: case for case in cases if "cold" in case}
    media = by_name.get("media") or by_name.get("vmdisk")
    million = by_name.get("million")
    if media is None:
        return {
            "kind": "projection_from_measured_rates",
            "skipped": True,
            "notes": ["no media/vmdisk case measured; cannot project bytes/s"],
        }
    logical = media["cold"].get("logical_bytes", 0)
    stored = media["cold"].get("stored_bytes", 0)
    cold_wall = media["cold"].get("wall_s", 0)
    restore_wall = media["restore"].get("wall_s", 0)
    verify_wall = media["verify_full"].get("wall_s", 0)
    cold_bps = logical / cold_wall if cold_wall else 0
    restore_bps = logical / restore_wall if restore_wall else 0
    verify_bps = logical / verify_wall if verify_wall else 0
    slabs = media["rounds"][0]["cold"].get("new_slabs", 0) if media["rounds"] else 0
    avg_slab = stored / slabs if slabs else 0
    million_files = million["cold"].get("files", 0) if million else 0
    million_wall = million["cold"].get("wall_s", 0) if million else 0
    return {
        "kind": "projection_from_measured_rates",
        "simulated_bytes": sim_bytes,
        "formula": {
            "cold_backup_seconds": "simulated_bytes / (media logical_bytes / media cold wall_s)",
            "restore_seconds": "simulated_bytes / (media logical_bytes / media restore wall_s)",
            "verify_seconds": "simulated_bytes / (media logical_bytes / media verify wall_s)",
            "slabs": "simulated_bytes / (media stored_bytes / media new_slabs)",
            "million_file_metadata_seconds": "1_000_000 / (million files / million cold wall_s)",
        },
        "inputs": {
            "media_logical_bytes": logical,
            "media_cold_wall_s": cold_wall,
            "media_restore_wall_s": restore_wall,
            "media_verify_wall_s": verify_wall,
            "media_stored_bytes": stored,
            "media_new_slabs": slabs,
            "million_files": million_files or None,
            "million_cold_wall_s": million_wall or None,
        },
        "measured_rates": {
            "cold_backup_bytes_per_s": round(cold_bps, 1),
            "restore_bytes_per_s": round(restore_bps, 1),
            "verify_bytes_per_s": round(verify_bps, 1),
        },
        "projected": {
            "cold_backup_seconds": round(sim_bytes / cold_bps, 1) if cold_bps else None,
            "restore_seconds": round(sim_bytes / restore_bps, 1) if restore_bps else None,
            "verify_seconds": round(sim_bytes / verify_bps, 1) if verify_bps else None,
            "slabs": int(sim_bytes / avg_slab) if avg_slab else None,
            "million_file_metadata_seconds": (
                round(1_000_000 / (million_files / million_wall), 1)
                if million_files and million_wall
                else None
            ),
        },
        "cold_tier_indicative_cost_usd": {
            "note": "indicative list prices from limnium_core::cost::PriceTable::indicative (not a provider quote)",
            "storage_usd_per_gb_month": 0.00099,
            "retrieval_usd_per_gb": 0.02,
            "projected_cold_storage_monthly_usd": round(sim_bytes / 1e9 * 0.00099, 2),
            "projected_full_cold_retrieval_usd": round(sim_bytes / 1e9 * 0.02, 2),
        },
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def _fmt_bytes(value):
    value = float(value)
    for unit, scale in (("TiB", 1024**4), ("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if abs(value) >= scale:
            return f"{value / scale:.2f} {unit}"
    return f"{int(value)} B"


def render_report(payload):
    lines = ["# Limnium scale benchmark report (#304)", ""]
    lines.append(f"- Generated: {payload['generated_utc']} on {payload['hardware'].get('platform', '?')}")
    lines.append(f"- Hardware: {json.dumps(payload['hardware'], sort_keys=True)}")
    lines.append(f"- Tools: {json.dumps(payload['tools'], sort_keys=True)}")
    lines.append(f"- Config: {json.dumps(payload['config'], sort_keys=True)}")
    lines.append(
        "- Every row below is a measured wall/CPU time unless a section is explicitly marked "
        "**projection**; timed values are medians across `config.rounds` round(s)."
    )
    lines.append("")
    lines.append("## Cases")
    lines.append("")
    lines.append(
        "| case | files | logical | stored | ratio | cold s | incr total s | incr Δ bytes | "
        "restore s | single-file s | verify s | sample verify s | prune s | peak RSS |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for case in payload["cases"]:
        if "cold" not in case:
            lines.append(
                f"| {case['name']} | FAILED: {str(case.get('error', '?'))[:120].replace('|', '/')} |"
            )
            continue
        cold = case["cold"]
        incr = case["rounds"][0]["incremental"]
        lines.append(
            f"| {case['name']} | {cold.get('files', 0)} | {_fmt_bytes(cold.get('logical_bytes', 0))} | "
            f"{_fmt_bytes(cold.get('stored_bytes', 0))} | {cold.get('ratio')} | "
            f"{case['cold']['wall_s']:.3f} | {case['incremental_total_s']:.3f} | "
            f"{int(case['incremental_upload_bytes'])} | {case['restore']['wall_s']:.3f} | "
            f"{case['rounds'][0].get('restore_path', {}).get('wall_s', float('nan')):.3f} | "
            f"{case['verify_full']['wall_s']:.3f} | "
            f"{case['rounds'][0]['verify_sample']['wall_s']:.3f} | "
            f"{case['prune']['wall_s']:.3f} | {_fmt_bytes(case['peak_child_rss_bytes'])} |"
        )
    lines.append("")
    lines.append("### Per-case detail")
    lines.append("")
    for case in payload["cases"]:
        if "cold" not in case:
            continue
        lines.append(f"#### {case['name']}")
        lines.append("")
        lines.append(f"- cold: {json.dumps(case['cold'], sort_keys=True)}")
        for item in case["rounds"][0]["incremental"]:
            lines.append(f"- incremental round {item['round']}: {json.dumps(item, sort_keys=True)}")
        lines.append(f"- restore: {json.dumps(case['restore'], sort_keys=True)}")
        lines.append(f"- verify: {json.dumps(case['verify_full'], sort_keys=True)}")
        lines.append(f"- prune: {json.dumps(case['prune'], sort_keys=True)}")
        lines.append("")
    proj = payload.get("petabyte_projection")
    if proj:
        lines.append("## Petabyte-scale projection (derived from measured rates — not a measurement)")
        lines.append("")
        if proj.get("skipped"):
            lines.append(f"- skipped: {'; '.join(proj.get('notes', []))}")
        else:
            lines.append(f"- Simulated vault size: {_fmt_bytes(proj['simulated_bytes'])}")
            lines.append(f"- Measured rates: {json.dumps(proj['measured_rates'], sort_keys=True)}")
            lines.append(f"- Inputs: {json.dumps(proj['inputs'], sort_keys=True)}")
            lines.append(f"- Formula: {json.dumps(proj['formula'], sort_keys=True)}")
            lines.append(f"- Projected: {json.dumps(proj['projected'], sort_keys=True)}")
            lines.append(
                f"- Cold-tier indicative cost: "
                f"{json.dumps(proj['cold_tier_indicative_cost_usd'], sort_keys=True)}"
            )
        lines.append("")
    if payload.get("skipped"):
        lines.append("## Skipped")
        lines.append("")
        for item in payload["skipped"]:
            lines.append(f"- {item}")
        lines.append("")
    return "\n".join(lines)


def main():
    if not os.path.exists(limnium):
        sys.exit(
            f"limnium binary not found at {limnium} — run `cargo build --release -p limnium-cli`"
        )
    work = tempfile.mkdtemp(prefix="limnium-scale-bench-")
    payload = {
        "version": 1,
        "kind": "limnium-scale-bench",
        "date": time.strftime("%Y-%m-%d", time.gmtime()),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "config": {
            "cases": CASES,
            "rounds": SCALE_ROUNDS,
            "source_files": SOURCE_FILES,
            "media_mb": MEDIA_MB,
            "archives_mb": ARCHIVES_MB,
            "databases_mb": DATABASES_MB,
            "vmdisk_mb": VMDISK_MB,
            "million_files": MILLION_FILES,
            "million_mutate": MILLION_MUTATE,
            "million_rounds": MILLION_ROUNDS,
            "chunk_kb": os.environ.get("BENCH_CHUNK_KB"),
            "profile": os.environ.get("BENCH_PROFILE"),
        },
        "hardware": hardware_info(),
        "tools": {
            "bench": {
                "limnium": first_line(run_cmd([limnium, "--version"]).stdout) or "present",
                "limnifs-engine": engine_version(),
            }
        },
        "cases": [],
        "skipped": [],
    }
    def run_case(name, seed_fn, mutate_fn):
        print(f"scale-bench: {name}", flush=True)
        try:
            payload["cases"].append(
                measure_case(name, work, seed_fn, mutate_fn, SCALE_ROUNDS)
            )
        except Exception as exc:  # noqa: BLE001 - record failures honestly
            payload["skipped"].append(f"scale case {name} failed: {exc}")
            payload["cases"].append({"name": name, "error": str(exc)[:400]})

    if "source" in CASES:
        run_case(
            "source",
            seed_source_tree,
            lambda src, round_idx, _base: _mutate_source_tree(src, round_idx),
        )
    if "media" in CASES:
        run_case(
            "media",
            seed_media,
            lambda src, round_idx, _base: _mutate_blobs(src, round_idx, "media"),
        )
    if "archives" in CASES:
        run_case(
            "archives",
            seed_archives,
            lambda src, round_idx, _base: _mutate_blobs(src, round_idx, "archive"),
        )
    if "databases" in CASES:
        run_case(
            "databases",
            seed_databases,
            lambda src, round_idx, _base: _mutate_blobs(src, round_idx, "table"),
        )
    if "vmdisk" in CASES:
        run_case(
            "vmdisk",
            seed_vmdisk,
            lambda src, round_idx, _base: _mutate_vmdisk(src, round_idx),
        )
    if "million" in CASES:
        run_case(
            "million",
            lambda src: {"files": seed_million_tree(src)[0]},
            lambda src, round_idx, _base: mutate_million_tree(
                src, round_idx, MILLION_MUTATE
            ),
        )
    payload["petabyte_projection"] = petabyte_projection(
        payload["cases"], PETABYTE_SIM_BYTES
    )
    payload["peak_child_rss_bytes"] = child_peak_rss_bytes()
    report = render_report(payload)
    out_dir = (
        os.environ.get("BENCH_OUT_DIR")
        or os.environ.get("RUNNER_TEMP")
        or os.getcwd()
    )
    os.makedirs(out_dir, exist_ok=True)
    report_path = os.path.join(
        out_dir, os.environ.get("BENCH_SCALE_REPORT_NAME", "bench_scale.md")
    )
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(report + "\n")
    json_path = os.environ.get("BENCH_SCALE_JSON_OUT") or os.path.join(
        out_dir, "bench_scale_results.json"
    )
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(report)
    print(f"\nreport written to {report_path}")
    print(f"results JSON written to {json_path}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(report + "\n")
    shutil.rmtree(work, ignore_errors=True)
    if payload.get("error"):
        return 1
    return 1 if any("failed" in item for item in payload.get("skipped", [])) else 0


def _mutate_source_tree(src, round_idx):
    rng = random.Random(13000 + round_idx)
    files = []
    for root, _dirs, names in os.walk(src):
        for name in names:
            files.append(os.path.join(root, name))
    files.sort()
    if not files:
        return 0, 0
    changed = max(1, len(files) // 50)
    for path in rng.sample(files, min(changed, len(files))):
        try:
            with open(path, "ab") as handle:
                handle.write(f"// mutation round {round_idx}\n".encode())
        except OSError:
            continue
    new_path = os.path.join(src, f"new-round-{round_idx}.rs")
    with open(new_path, "wb") as handle:
        handle.write(text_blob(4096, 14000 + round_idx))
    return changed, 1


def _mutate_blobs(src, round_idx, prefix):
    rng = random.Random(11000 + round_idx)
    names = sorted(os.listdir(src))
    candidates = [name for name in names if name.startswith(prefix.split("archive")[0])]
    if not candidates:
        candidates = names
    for name in candidates[: max(1, len(candidates) // 16)]:
        path = os.path.join(src, name)
        try:
            size = os.path.getsize(path)
            with open(path, "r+b") as handle:
                offset = rng.randrange(0, max(1, size - 4096))
                handle.seek(offset)
                handle.write(rng.randbytes(min(4096, size - offset)))
        except OSError:
            continue
    new_path = os.path.join(src, f"{prefix}-new-{round_idx}.bin")
    with open(new_path, "wb") as handle:
        handle.write(rng.randbytes(64 * 1024))


def _mutate_vmdisk(src, round_idx):
    rng = random.Random(12000 + round_idx)
    path = os.path.join(src, "disk.img")
    size = os.path.getsize(path)
    with open(path, "r+b") as handle:
        for _ in range(8):
            offset = rng.randrange(0, max(1, size - 4096))
            handle.seek(offset)
            handle.write(rng.randbytes(4096))


if __name__ == "__main__":
    sys.exit(main())
