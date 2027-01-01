#!/usr/bin/env python3
"""Limnium vault benchmark suite (#15).

Measures Limnium's backup (cold + incremental mutation rounds), restore,
random-file restore, verify (full + sampled + frame audit), and prune on
a fixed synthetic corpus, plus the same workload for restic / borg /
kopia when their CLI is installed. Tools that are absent are reported as
skipped, never fabricated.

Every operation records wall time, CPU-s (children rusage user+sys),
per-child peak RSS where the platform reports it (POSIX wait4),
uploaded bytes (on-disk repository/vault delta), and repository/vault
size after the operation. A `limnium[encrypted]` phase measures the same
workload on a recipient-encrypted vault (encryption overhead). The companion `bench/squashfs_amp.py` harness
measures bytes decompressed per useful byte for cold 4 KiB random reads
(zstd-15 SquashFS vs seekable frames).

Output: one `bench_*.md` artifact (default `bench_limnium.md` in
`$BENCH_OUT_DIR`, `$RUNNER_TEMP`, or the cwd), printed to stdout and
appended to `$GITHUB_STEP_SUMMARY` when set.
"""

import json
import os
import platform
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import squashfs_amp  # noqa: E402

CORPUS_MB = int(os.environ.get("BENCH_CORPUS_MB", "256"))
INCR_ROUNDS = int(os.environ.get("BENCH_INCR_ROUNDS", "5"))
VERIFY_SAMPLE = os.environ.get("BENCH_VERIFY_SAMPLE")
PRUNE_KEEP = int(os.environ.get("BENCH_PRUNE_KEEP", "3"))
# Synthetic mutation model (configurable rates/bytes per round).
MUTATE_MODIFY = int(os.environ.get("BENCH_MUTATE_MODIFY", "1"))
MUTATE_APPEND = int(os.environ.get("BENCH_MUTATE_APPEND", "1"))
MUTATE_NEW = int(os.environ.get("BENCH_MUTATE_NEW", "1"))
MUTATE_DELETE = int(os.environ.get("BENCH_MUTATE_DELETE", "1"))
MUTATE_MODIFY_BYTES = int(os.environ.get("BENCH_MUTATE_MODIFY_BYTES", "4096"))
MUTATE_APPEND_BYTES = int(os.environ.get("BENCH_MUTATE_APPEND_BYTES", str(64 * 1024)))
MUTATE_NEW_BYTES = int(os.environ.get("BENCH_MUTATE_NEW_BYTES", str(64 * 1024)))
REPORT_NAME = os.environ.get("BENCH_REPORT_NAME", "bench_limnium.md")
# Multi-round / variance controls (#304). Nightly runs use BENCH_ROUNDS>=3;
# the gate needs phase_samples to apply the noise band.
ROUNDS = max(1, int(os.environ.get("BENCH_ROUNDS", "1")))
WARMUP_ROUNDS = max(0, int(os.environ.get("BENCH_WARMUP", "0")))
# Optional default-profile overrides used for chunking/perf tuning runs
# (recorded in config so the gate never compares different workloads).
CHUNK_KB = os.environ.get("BENCH_CHUNK_KB") or None
PROFILE = os.environ.get("BENCH_PROFILE") or None
# RSS reporting: getrusage(RUSAGE_CHILDREN).ru_maxrss is bytes on macOS
# and KiB on Linux.
RSS_SCALE = 1 if platform.system() == "Darwin" else 1024
# Fast tuning sweeps (chunk/profile comparisons) can skip the cold-restore
# budget example and the squashfs amplification harness; the skip is
# recorded in `skipped` and `cold_restore_budget.notes` (never silent).
SKIP_EXTRAS = os.environ.get("BENCH_SKIP_EXTRAS", "") not in ("", "0", "false")
# Profile comparison corpus (#273): <profile> comparison rows measure the
# same deterministic corpus under the active-tier default (`balanced`) and
# the archive-tier default (`archive`), recording image size, incremental
# update-transfer bytes, create and restore time.
PROFILE_COMPARE_MB = int(os.environ.get("BENCH_PROFILE_CORPUS_MB", "16"))
PROFILE_COMPARE_ROUNDS = int(os.environ.get("BENCH_PROFILE_INCR_ROUNDS", "2"))
PROFILE_COMPARE_NAMES = [
    name.strip()
    for name in os.environ.get("BENCH_PROFILE_NAMES", "balanced,archive").split(",")
    if name.strip()
]

limnium = shutil.which("limnium") or os.path.join(
    os.getcwd(), "target", "release", "limnium"
)
MB = 1024 * 1024


def tool_missing(binary):
    return shutil.which(binary) is None


# ---------------------------------------------------------------------------
# Measurement primitives
# ---------------------------------------------------------------------------


def child_cpu():
    """Cumulative CPU seconds (user+sys) of terminated child processes."""
    try:
        ru = resource.getrusage(resource.RUSAGE_CHILDREN)
        return ru.ru_utime + ru.ru_stime
    except (AttributeError, ValueError):  # pragma: no cover - platform fallback
        return 0.0


def child_peak_rss_bytes():
    """Peak RSS (bytes) observed for any terminated child process so far."""
    try:
        ru = resource.getrusage(resource.RUSAGE_CHILDREN)
        return int(ru.ru_maxrss) * RSS_SCALE
    except (AttributeError, ValueError):  # pragma: no cover - platform fallback
        return 0


class OpResult:
    def __init__(self, wall_s, cpu_s, stdout, stderr, rc, peak_rss_bytes=0):
        self.wall_s = wall_s
        self.cpu_s = cpu_s
        self.stdout = stdout
        self.stderr = stderr
        self.rc = rc
        # Peak RSS of the measured child process tree when the platform
        # reports it (POSIX `wait4`); 0 when unavailable.
        self.peak_rss_bytes = peak_rss_bytes


# Peak RSS of the most recent measured child (reset by every run_cmd).
_LAST_RSS = 0


def _rusage_peak_bytes(ru):
    """Normalize `ru_maxrss` to bytes (macOS reports bytes, Linux KiB)."""
    value = int(getattr(ru, "ru_maxrss", 0) or 0)
    if value <= 0:
        return 0
    if sys.platform != "darwin":
        value *= 1024
    return value


def _run_posix(args, env=None, cwd=None, timeout=7200):
    """Run a child capture stdout/stderr and return its wait4 peak RSS."""
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        cpu0 = child_cpu()
        start = time.monotonic()
        proc = subprocess.Popen(
            args,
            env=env,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=out_f,
            stderr=err_f,
        )
        deadline = start + timeout if timeout else None
        status = None
        rusage = None
        timed_out = False
        while True:
            pid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
            if pid == proc.pid:
                break
            if deadline is not None and time.monotonic() > deadline:
                proc.kill()
                _pid, status, rusage = os.wait4(proc.pid, 0)
                timed_out = True
                break
            time.sleep(0.002)
        wall = time.monotonic() - start
        try:
            proc.returncode = os.waitstatus_to_exitcode(status)
        except ValueError:
            proc.returncode = -1
        out_f.seek(0)
        err_f.seek(0)
        stdout = out_f.read().decode("utf-8", "replace")
        stderr = err_f.read().decode("utf-8", "replace")
        if timed_out:
            raise subprocess.TimeoutExpired(args, timeout, output=stdout, stderr=stderr)
        cpu = max(0.0, child_cpu() - cpu0)
        return wall, cpu, stdout, stderr, proc.returncode, _rusage_peak_bytes(rusage)


def run_cmd(args, env=None, cwd=None, timeout=7200):
    global _LAST_RSS
    if os.name == "posix":
        wall, cpu, stdout, stderr, rc, rss = _run_posix(args, env, cwd, timeout)
    else:  # pragma: no cover - Windows fallback (no per-child wait4 RSS)
        cpu0 = child_cpu()
        start = time.monotonic()
        proc = subprocess.run(
            args,
            env=env,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        wall = time.monotonic() - start
        cpu = max(0.0, child_cpu() - cpu0)
        stdout, stderr, rc, rss = proc.stdout or "", proc.stderr or "", proc.returncode, 0
    _LAST_RSS = rss
    return OpResult(wall, cpu, stdout, stderr, rc, rss)


def run_checked(args, env=None, cwd=None, timeout=7200):
    out = run_cmd(args, env=env, cwd=cwd, timeout=timeout)
    if out.rc != 0:
        detail = (out.stderr or out.stdout).strip().splitlines()
        detail = detail[-1][:240] if detail else f"exit {out.rc}"
        raise RuntimeError(f"`{' '.join(args)}` failed: {detail}")
    return out


def timed_block(actions):
    """Run zero-arg action callables as one measured operation."""
    global _LAST_RSS
    cpu0 = child_cpu()
    start = time.monotonic()
    results = []
    peak = 0
    for action in actions:
        results.append(action())
        peak = max(peak, _LAST_RSS)
    _LAST_RSS = peak
    return time.monotonic() - start, max(0.0, child_cpu() - cpu0), results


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
    lock = os.path.join(os.getcwd(), "Cargo.lock")
    try:
        text = open(lock, encoding="utf-8").read()
    except OSError:
        return None
    marker = 'name = "limnifs-core"\nversion = "'
    idx = text.find(marker)
    if idx < 0:
        return None
    rest = text[idx + len(marker) :]
    return rest.split('"', 1)[0]


# ---------------------------------------------------------------------------
# Deterministic corpus + mutation model
# ---------------------------------------------------------------------------


def seed_corpus(src, corpus_mb=None):
    """Deterministic mixed corpus: compressible text + incompressible noise."""
    corpus_mb = CORPUS_MB if corpus_mb is None else corpus_mb
    rng = random.Random(12345)
    text_unit = (b"the quick brown fox jumps over the lazy dog. " * 24_000)[:MB]
    os.makedirs(src, exist_ok=True)
    written = 0
    files = 0
    while written < corpus_mb * MB:
        for name, blob in (("text", text_unit), ("noise", rng.randbytes(MB))):
            with open(os.path.join(src, f"{name}{files:03d}.bin"), "wb") as f:
                f.write(blob)
            written += len(blob)
        files += 1
    return written


def _deterministic_bytes(n, seed):
    return random.Random(seed).randbytes(n)


def apply_mutation(src, round_idx, base_files):
    """Apply one deterministic mutation round to a source copy.

    Changes are content-defined and reproducible for every tool:
    overwrite a fixed byte window in `MUTATE_MODIFY` files, append
    `MUTATE_APPEND_BYTES` to `appends.log` for `MUTATE_APPEND` streams,
    add `MUTATE_NEW` files, and delete the previous round's added files
    for `MUTATE_DELETE`.
    """
    rng = random.Random(9000 + round_idx)
    # Modify existing files (same-size overwrite keeps chunk boundaries
    # stable; one or a few chunks change).
    for i in range(MUTATE_MODIFY):
        if not base_files:
            break
        name = base_files[(round_idx * 7 + i * 13) % len(base_files)]
        path = os.path.join(src, name)
        if not os.path.exists(path):
            continue
        data = bytearray(open(path, "rb").read())
        size = min(MUTATE_MODIFY_BYTES, len(data))
        if size <= 0:
            continue
        offset = rng.randrange(0, max(1, len(data) - size + 1))
        data[offset : offset + size] = _deterministic_bytes(size, 5000 + round_idx * 31 + i)
        open(path, "wb").write(bytes(data))
    # Append to a log file (append-only mutation).
    if MUTATE_APPEND > 0:
        path = os.path.join(src, "appends.log")
        with open(path, "ab") as f:
            for i in range(MUTATE_APPEND):
                f.write(_deterministic_bytes(MUTATE_APPEND_BYTES, 6000 + round_idx * 17 + i))
    # Add new small files.
    new_dir = os.path.join(src, "new")
    os.makedirs(new_dir, exist_ok=True)
    for i in range(MUTATE_NEW):
        path = os.path.join(new_dir, f"round-{round_idx:02d}-{i}.bin")
        open(path, "wb").write(_deterministic_bytes(MUTATE_NEW_BYTES, 7000 + round_idx * 29 + i))
    # Delete the previous round's added files.
    if MUTATE_DELETE > 0 and round_idx > 1:
        prev_dir = os.path.join(src, "new")
        for i in range(MUTATE_DELETE):
            path = os.path.join(prev_dir, f"round-{round_idx - 1:02d}-{i}.bin")
            if os.path.exists(path):
                os.remove(path)


def base_file_list(src):
    return sorted(
        name
        for name in os.listdir(src)
        if os.path.isfile(os.path.join(src, name))
        and (name.startswith("text") or name.startswith("noise"))
    )


# ---------------------------------------------------------------------------
# Result collection
# ---------------------------------------------------------------------------


class Bench:
    def __init__(self):
        self.rows = []
        self.versions = {}
        self.skipped = []
        self.notes = []
        self.logical_bytes = 0
        self.phase_samples = {}
        self.phase_stats = {}
        self.peak_rss_bytes = 0

    def add(
        self,
        tool,
        op,
        wall_s=0.0,
        cpu_s=0.0,
        uploaded_bytes=0,
        total_bytes=0,
        notes="",
        measured=True,
        skipped=False,
        peak_rss_bytes=None,
    ):
        if peak_rss_bytes is None:
            peak_rss_bytes = _LAST_RSS if measured and not skipped else 0
        self.rows.append(
            {
                "tool": tool,
                "op": op,
                "wall_s": wall_s,
                "cpu_s": cpu_s,
                "uploaded_bytes": uploaded_bytes,
                "total_bytes": total_bytes,
                "peak_rss_bytes": int(peak_rss_bytes),
                "notes": notes,
                "measured": measured,
                "skipped": skipped,
            }
        )

    def skip_tool(self, tool, why):
        self.versions[tool] = why
        self.skipped.append(f"{tool}: {why}")
        self.add(tool, "all", notes=why, measured=False, skipped=True)

    def rows_for(self, tool):
        return [r for r in self.rows if r["tool"] == tool]


def maybe_pin(tool, version_text):
    key = "BENCH_PIN_" + tool.upper().replace("-", "_")
    expected = os.environ.get(key)
    if expected and expected not in version_text:
        return f"version pin mismatch ({key}={expected!r}, found {version_text!r})"
    return None


# ---------------------------------------------------------------------------
# Limnium workload
# ---------------------------------------------------------------------------


def limnium_backup_args(src, tag):
    """Arguments for one `limnium backup` (default profile plus optional
    chunk/profile overrides recorded in the results config)."""
    args = [limnium, "backup", src, "--tag", tag, "--json"]
    if PROFILE:
        args.extend(["--profile", PROFILE])
    if CHUNK_KB:
        args.extend(["--chunk-kb", str(CHUNK_KB)])
    return args


def bench_limnium_round(work, base_src, round_idx, bench):
    """One timed round of the default-profile Limnium workload."""
    src = os.path.join(work, f"limnium-src-{round_idx}")
    shutil.copytree(base_src, src)
    vault = os.path.join(work, f"limnium-vault-{round_idx}")
    env = {**os.environ, "LIMNIUM_VAULT": vault}
    base_files = base_file_list(src)
    run_checked([limnium, "init"], env=env)

    def backup(tag):
        before = dir_bytes(vault)
        out = run_checked(limnium_backup_args(src, tag), env=env)
        after = dir_bytes(vault)
        entry = json.loads(out.stdout)
        bench.add(
            "limnium",
            f"backup ({tag})",
            out.wall_s,
            out.cpu_s,
            after - before,
            after,
            notes=(
                f"{entry.get('new_slabs', '?')} new slab(s), "
                f"{entry.get('new_drops', '?')} new drop(s), "
                f"seq {entry.get('seq', '?')}"
            ),
        )
        return entry

    backup("cold")
    for i in range(1, INCR_ROUNDS + 1):
        apply_mutation(src, i, base_files)
        backup(f"incr{i}")

    # Full verify, sampled 1% verify, frame audit.
    before = dir_bytes(vault)
    full = run_checked([limnium, "verify", "--json"], env=env)
    full_json = json.loads(full.stdout)
    verified = int(full_json.get("verified", 0))
    failed = full_json.get("failed", [])
    failed_n = len(failed) if isinstance(failed, list) else int(failed or 0)
    bench.add(
        "limnium",
        "verify (full)",
        full.wall_s,
        full.cpu_s,
        0,
        dir_bytes(vault),
        notes=f"{verified} drops verified, {failed_n} failed, {full_json.get('plaintext_bytes', 0)} plaintext bytes",
    )
    sample = (
        int(VERIFY_SAMPLE)
        if VERIFY_SAMPLE is not None
        else max(1, verified // 100)
    )
    samp = run_checked([limnium, "verify", "--sample", str(sample), "--json"], env=env)
    samp_json = json.loads(samp.stdout)
    bench.add(
        "limnium",
        f"verify (sample {sample}, ~1%)",
        samp.wall_s,
        samp.cpu_s,
        0,
        dir_bytes(vault),
        notes=f"{samp_json.get('verified', 0)} drops verified, {samp_json.get('coverage', 0):.2f} coverage",
    )
    frames = run_cmd([limnium, "verify", "--frames", "--sample", "16", "--json"], env=env)
    if frames.rc == 0:
        frames_json = json.loads(frames.stdout)
        bench.add(
            "limnium",
            "verify --frames (sample 16)",
            frames.wall_s,
            frames.cpu_s,
            0,
            dir_bytes(vault),
            notes=(
                f"{frames_json.get('drops_audited', 0)} drop(s), "
                f"{frames_json.get('frames_verified', 0)} frame(s) verified, "
                f"{len(frames_json.get('failed_frames', []))} failed, "
                f"{frames_json.get('not_auditable', 0)} not auditable"
            ),
        )
    else:
        bench.add(
            "limnium",
            "verify --frames (sample 16)",
            frames.wall_s,
            frames.cpu_s,
            0,
            dir_bytes(vault),
            notes=f"failed: {(frames.stderr or frames.stdout).strip()[:160]}",
            measured=False,
        )

    # Random single-file restore from the oldest snapshot (flat lookup),
    # measured before prune removes snapshot 1.
    dest1 = os.path.join(work, f"limnium-random-{round_idx}")
    rand = run_checked(
        [limnium, "restore", "1", "--path", "text000.bin", "--to", dest1, "--json"],
        env=env,
    )
    rj1 = json.loads(rand.stdout)
    bench.add(
        "limnium",
        "restore (path, snapshot 1)",
        rand.wall_s,
        rand.cpu_s,
        0,
        dir_bytes(vault),
        notes=f"{rj1.get('files', 0)} file(s), {rj1.get('bytes', 0)} B (single-file lookup)",
    )

    # Prune to keep the newest PRUNE_KEEP (1 cold + 5 incr = 6 → keeps 3 = 50%).
    before = dir_bytes(vault)
    prune = run_checked(
        [limnium, "prune", "--keep-latest", str(PRUNE_KEEP), "--json"], env=env
    )
    after = dir_bytes(vault)
    pj = json.loads(prune.stdout)
    bench.add(
        "limnium",
        f"prune (keep {PRUNE_KEEP})",
        prune.wall_s,
        prune.cpu_s,
        after - before,
        after,
        notes=(
            f"pruned {pj.get('pruned_snapshots', 0)} snapshot(s), "
            f"{pj.get('pruned_manifests', 0)} manifest(s), "
            f"{pj.get('dead_slabs', 0)} slab(s), "
            f"reclaimed {pj.get('reclaimed_bytes', 0)} B"
        ),
    )

    # Full restore of the latest snapshot.
    dest = os.path.join(work, f"limnium-restored-{round_idx}")
    rest = run_checked(
        [limnium, "restore", str(INCR_ROUNDS + 1), "--to", dest, "--json"], env=env
    )
    rj = json.loads(rest.stdout)
    bench.add(
        "limnium",
        "restore (latest)",
        rest.wall_s,
        rest.cpu_s,
        0,
        dir_bytes(vault),
        notes=f"{rj.get('files', 0)} file(s), {rj.get('bytes', 0)} B",
    )

    # Random single-file restore from the oldest snapshot was measured
    # before prune above.

    status = json.loads(run_checked([limnium, "status", "--json"], env=env).stdout)
    bench.notes.append(
        f"limnium status after prune: {status.get('snapshots')} snapshots, "
        f"{status.get('slabs')} slabs, {status.get('slab_bytes')} slab bytes"
    )


def _round_phase_samples(round_bench):
    """Derive the gate's phase metrics from one round's rows."""
    import compare_results as gate  # same directory; pure stdlib

    totals = gate.phase_totals({"rows": round_bench.rows})
    return {metric: value for metric, (value, count) in totals.items() if count > 0}


def _merge_round_rows(rounds):
    """Merge per-round rows by (tool, op) using the median of each
    numeric field. Row order follows the first round."""
    merged = []
    index = {}
    for round_rows in rounds:
        for row in round_rows:
            key = (row["tool"], row["op"])
            if key not in index:
                clone = dict(row)
                clone["_samples"] = {
                    "wall_s": [row["wall_s"]],
                    "cpu_s": [row["cpu_s"]],
                    "uploaded_bytes": [row["uploaded_bytes"]],
                    "total_bytes": [row["total_bytes"]],
                }
                index[key] = clone
                merged.append(clone)
            else:
                slot = index[key]
                slot["_samples"]["wall_s"].append(row["wall_s"])
                slot["_samples"]["cpu_s"].append(row["cpu_s"])
                slot["_samples"]["uploaded_bytes"].append(row["uploaded_bytes"])
                slot["_samples"]["total_bytes"].append(row["total_bytes"])
    for row in merged:
        samples = row.pop("_samples")
        for field, values in samples.items():
            ordered = sorted(values)
            middle = ordered[len(ordered) // 2]
            row[field] = round(middle, 6)
        row["rounds"] = len(samples["wall_s"])
        if len(samples["wall_s"]) > 1:
            row["wall_samples_s"] = [round(v, 6) for v in samples["wall_s"]]
            row["wall_min_s"] = round(min(samples["wall_s"]), 6)
            row["wall_max_s"] = round(max(samples["wall_s"]), 6)
    return merged


def bench_limnium(work, base_src, bench):
    """Run the Limnium workload `ROUNDS` timed times (after
    `WARMUP_ROUNDS` discarded warm-up rounds) and aggregate medians with
    per-phase samples for the variance-aware gate (#304)."""
    if not os.path.exists(limnium):
        bench.skip_tool("limnium", "limnium binary not found")
        return
    version = first_line(run_cmd([limnium, "--version"]).stdout)
    bench.versions["limnium"] = version or "present"
    ev = engine_version()
    if ev:
        bench.versions["limnifs-engine"] = ev
    pin_note = maybe_pin("limnium", bench.versions["limnium"])
    if pin_note:
        bench.skip_tool("limnium", pin_note)
        return
    try:
        for idx in range(WARMUP_ROUNDS):
            warm = Bench()
            warm.logical_bytes = bench.logical_bytes
            bench_limnium_round(work, base_src, f"warm{idx}", warm)
        round_benches = []
        samples = {}
        for idx in range(ROUNDS):
            round_bench = Bench()
            round_bench.logical_bytes = bench.logical_bytes
            bench_limnium_round(work, base_src, idx, round_bench)
            phase = _round_phase_samples(round_bench)
            for metric, value in phase.items():
                samples.setdefault(metric, []).append(round(value, 6))
            round_benches.append(round_bench)
    except Exception as exc:  # noqa: BLE001 - record failure honestly
        bench.add("limnium", "failed", notes=str(exc)[:240], measured=False, skipped=True)
        bench.skipped.append(f"limnium: {exc}")
        return
    bench.rows.extend(_merge_round_rows([rb.rows for rb in round_benches]))
    import compare_results as gate  # same directory; pure stdlib

    for metric, values in samples.items():
        bench.phase_samples[metric] = values
        bench.phase_stats[metric] = gate.stats_from_samples(values)
    for rb in round_benches:
        for note in rb.notes:
            if note not in bench.notes:
                bench.notes.append(note)
    bench.peak_rss_bytes = max(bench.peak_rss_bytes, child_peak_rss_bytes())
    if ROUNDS > 1:
        bench.notes.append(
            f"limnium phases aggregated as medians over {ROUNDS} timed round(s) "
            f"(+{WARMUP_ROUNDS} warm-up round(s)); per-phase samples in "
            "`phase_samples`, IQR used as the gate's noise band"
        )


# ---------------------------------------------------------------------------
# Compression profile comparison (#273)
# ---------------------------------------------------------------------------


def bench_limnium_profiles(work, bench):
    """Measure the active-tier default (`balanced`) against the
    archive-tier default (`archive`) on one dedicated snapshot corpus:
    cold image size, incremental update-transfer bytes, create and
    restore time (#273).

    Rows use tool names `limnium[<profile>]` so the regression gate —
    which filters `tool == "limnium"` and the default-profile phase
    names — never mixes profile-comparison rows into the baseline
    phases.
    """
    if not os.path.exists(limnium):
        return
    for name in PROFILE_COMPARE_NAMES:
        tool = f"limnium[{name}]"
        try:
            base = os.path.join(work, f"profile-{name}-base")
            seed_corpus(base, PROFILE_COMPARE_MB)
            src = os.path.join(work, f"profile-{name}-src")
            shutil.copytree(base, src)
            vault = os.path.join(work, f"profile-{name}-vault")
            env = {**os.environ, "LIMNIUM_VAULT": vault}
            base_files = base_file_list(src)
            run_checked([limnium, "init"], env=env)
            before = dir_bytes(vault)
            cold_args = [
                limnium,
                "backup",
                src,
                "--tag",
                "cold",
                "--profile",
                name,
                "--json",
            ]
            if CHUNK_KB:
                cold_args.extend(["--chunk-kb", str(CHUNK_KB)])
            cold = run_checked(cold_args, env=env)
            after = dir_bytes(vault)
            bench.add(
                tool,
                "backup (cold)",
                cold.wall_s,
                cold.cpu_s,
                after - before,
                after,
                notes=(
                    f"profile {name}: cold image on the {PROFILE_COMPARE_MB} MiB "
                    "profile-compare corpus"
                ),
            )
            for i in range(1, PROFILE_COMPARE_ROUNDS + 1):
                apply_mutation(src, i, base_files)
                before = dir_bytes(vault)
                incr_args = [
                    limnium,
                    "backup",
                    src,
                    "--tag",
                    f"incr{i}",
                    "--profile",
                    name,
                    "--json",
                ]
                if CHUNK_KB:
                    incr_args.extend(["--chunk-kb", str(CHUNK_KB)])
                out = run_checked(incr_args, env=env)
                after = dir_bytes(vault)
                bench.add(
                    tool,
                    f"backup (incr{i})",
                    out.wall_s,
                    out.cpu_s,
                    after - before,
                    after,
                    notes=f"profile {name}: incremental update transfer",
                )
            dest = os.path.join(work, f"profile-{name}-restored")
            rest = run_checked(
                [
                    limnium,
                    "restore",
                    str(PROFILE_COMPARE_ROUNDS + 1),
                    "--to",
                    dest,
                    "--json",
                ],
                env=env,
            )
            rj = json.loads(rest.stdout)
            bench.add(
                tool,
                "restore (latest)",
                rest.wall_s,
                rest.cpu_s,
                0,
                dir_bytes(vault),
                notes=(
                    f"profile {name}: {rj.get('files', 0)} file(s), "
                    f"{rj.get('bytes', 0)} B"
                ),
            )
        except Exception as exc:  # noqa: BLE001 - record failure honestly
            bench.add(tool, "failed", notes=str(exc)[:240], measured=False, skipped=True)
            bench.skipped.append(f"{tool}: {exc}")


# ---------------------------------------------------------------------------
# Encryption overhead (#306)
# ---------------------------------------------------------------------------


def bench_limnium_encryption(work, base_src, bench):
    """Same workload with a recipient-encrypted vault (X25519 + AEAD).

    Rows use the `limnium[encrypted]` tool label so the default-profile
    regression gate never mixes them into the `limnium` baseline. The
    scorecard compares these rows with the plain `limnium` rows from the
    same run to report encryption overhead (wall/CPU/image size); when the
    rows are absent the scorecard reports "not measured", never a guess.
    """
    tool = "limnium[encrypted]"
    if not os.path.exists(limnium):
        bench.skip_tool(tool, "limnium binary not found")
        return
    version = first_line(run_cmd([limnium, "--version"]).stdout)
    bench.versions[tool] = version or "present"
    pin_note = maybe_pin(tool, bench.versions[tool])
    if pin_note:
        bench.skip_tool(tool, pin_note)
        return
    try:
        src = os.path.join(work, "encrypted-src")
        shutil.copytree(base_src, src)
        identity = os.path.join(work, "encrypted-identity.json")
        generated = run_checked(
            [limnium, "key", "generate", "--out", identity, "--json"]
        )
        public = json.loads(generated.stdout)["public_key"]
        vault = os.path.join(work, "encrypted-vault")
        env = {**os.environ, "LIMNIUM_VAULT": vault}
        run_checked([limnium, "init", "--recipient", public], env=env)
        base_files = base_file_list(src)

        def backup(tag):
            before = dir_bytes(vault)
            out = run_checked(
                [limnium, "backup", src, "--tag", tag, "--identity", identity, "--json"],
                env=env,
            )
            after = dir_bytes(vault)
            note = "encrypted vault (X25519 recipient, AEAD drop sealing)"
            if tag == "cold":
                try:
                    entry = json.loads(out.stdout)
                    note += (
                        f"; {entry.get('new_slabs', '?')} new slab(s), "
                        f"{entry.get('new_drops', '?')} new drop(s)"
                    )
                except ValueError:
                    pass
            bench.add(
                tool,
                f"backup ({tag})",
                out.wall_s,
                out.cpu_s,
                after - before,
                after,
                notes=note,
            )

        backup("cold")
        for i in range(1, INCR_ROUNDS + 1):
            apply_mutation(src, i, base_files)
            backup(f"incr{i}")
        dest = os.path.join(work, "encrypted-restored")
        restore = run_checked(
            [
                limnium,
                "restore",
                str(INCR_ROUNDS + 1),
                "--to",
                dest,
                "--identity",
                identity,
                "--json",
            ],
            env=env,
        )
        try:
            rj = json.loads(restore.stdout)
            restored = f"{rj.get('files', 0)} file(s), {rj.get('bytes', 0)} B"
        except ValueError:
            restored = "restored"
        bench.add(
            tool,
            "restore (latest)",
            restore.wall_s,
            restore.cpu_s,
            0,
            dir_bytes(vault),
            notes=restored,
        )
    except Exception as exc:  # noqa: BLE001 - record failure honestly
        bench.add(tool, "failed", notes=str(exc)[:240], measured=False, skipped=True)
        bench.skipped.append(f"{tool}: {exc}")


# ---------------------------------------------------------------------------
# Cold random-file restore slab-fetch budget (#88)
# ---------------------------------------------------------------------------


def cold_restore_budget():
    """Run the deterministic 100-file / 10 TiB-simulated cold restore
    budget harness (a limnium-core example) and return its JSON row."""
    cargo = os.environ.get("CARGO") or shutil.which("cargo") or "cargo"
    cmd = [
        cargo,
        "run",
        "--quiet",
        "--release",
        "-p",
        "limnium-core",
        "--example",
        "cold_restore_budget",
    ]
    try:
        out = run_cmd(cmd, timeout=1800)
    except Exception as exc:  # noqa: BLE001 - record harness failure honestly
        return {"skipped": True, "notes": f"cold restore budget example failed: {exc}"}
    if out.rc != 0:
        detail = (out.stderr or out.stdout).strip().splitlines()
        detail = detail[-1][:240] if detail else f"exit {out.rc}"
        return {
            "skipped": True,
            "notes": f"cold restore budget example failed: {detail}",
        }
    for line in reversed(out.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            row["skipped"] = False
            return row
    return {
        "skipped": True,
        "notes": "cold restore budget example emitted no JSON row",
    }


# ---------------------------------------------------------------------------
# Competitors
# ---------------------------------------------------------------------------


def _competitor_version(bench, tool, args):
    if tool_missing(tool):
        bench.skip_tool(tool, "not installed — skipped")
        return None
    out = run_cmd([tool, *args])
    version = first_line(out.stdout or out.stderr)
    bench.versions[tool] = version or "present"
    pin_note = maybe_pin(tool, bench.versions[tool])
    if pin_note:
        bench.skip_tool(tool, pin_note)
        return None
    return bench.versions[tool]


def bench_restic(work, base_src, bench):
    if _competitor_version(bench, "restic", ["version"]) is None:
        return
    src = os.path.join(work, "restic-src")
    shutil.copytree(base_src, src)
    repo = os.path.join(work, "restic-repo")
    env = {**os.environ, "RESTIC_REPOSITORY": repo, "RESTIC_PASSWORD": "bench"}
    base_files = base_file_list(src)
    try:
        run_checked(["restic", "init"], env=env)

        def backup(tag):
            before = dir_bytes(repo)
            out = run_checked(["restic", "backup", src], env=env)
            after = dir_bytes(repo)
            bench.add(
                "restic",
                f"backup ({tag})",
                out.wall_s,
                out.cpu_s,
                after - before,
                after,
            )

        backup("cold")
        for i in range(1, INCR_ROUNDS + 1):
            apply_mutation(src, i, base_files)
            backup(f"incr{i}")

        before = dir_bytes(repo)
        prune = run_checked(
            ["restic", "forget", "--keep-last", str(PRUNE_KEEP), "--prune"],
            env=env,
        )
        after = dir_bytes(repo)
        bench.add(
            "restic",
            f"prune (forget --keep-last {PRUNE_KEEP} --prune)",
            prune.wall_s,
            prune.cpu_s,
            after - before,
            after,
        )

        verify = run_checked(["restic", "check"], env=env)
        bench.add(
            "restic",
            "verify (check)",
            verify.wall_s,
            verify.cpu_s,
            0,
            dir_bytes(repo),
            notes="repository structure check (restic check)",
        )

        dest = os.path.join(work, "restic-restored")
        restore = run_checked(["restic", "restore", "latest", "--target", dest], env=env)
        bench.add(
            "restic",
            "restore (latest)",
            restore.wall_s,
            restore.cpu_s,
            0,
            dir_bytes(repo),
        )
    except Exception as exc:  # noqa: BLE001 - record failed competitor honestly
        bench.add("restic", "failed", notes=str(exc)[:240], measured=False, skipped=True)
        bench.skipped.append(f"restic: {exc}")


def _run_first_supported(candidates, env=None):
    """Run candidate command lists; retry only on 'unknown command' errors."""
    last = None
    for args in candidates:
        out = run_cmd(args, env=env)
        if out.rc == 0:
            return out, args
        msg = (out.stderr + out.stdout).lower()
        unsupported = any(
            token in msg
            for token in (
                "unknown command",
                "unrecognized",
                "not a valid command",
                "no such command",
                "unknown subcommand",
                "flag provided but not defined",
                "unknown flag",
                "invalid choice",
                "usage: borg check",
            )
        )
        if not unsupported:
            raise RuntimeError(
                f"`{' '.join(args)}` failed: {(out.stderr or out.stdout).strip()[:200]}"
            )
        last = out
    raise RuntimeError(f"no supported command variant: {last}")


def bench_borg(work, base_src, bench):
    if _competitor_version(bench, "borg", ["--version"]) is None:
        return
    src = os.path.join(work, "borg-src")
    shutil.copytree(base_src, src)
    repo = os.path.join(work, "borg-repo")
    env = {
        **os.environ,
        "BORG_PASSPHRASE": "",
        "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "yes",
        "BORG_RELOCATED_REPO_ACCESS_IS_OK": "yes",
    }
    base_files = base_file_list(src)
    try:
        run_checked(["borg", "init", "-e", "none", repo], env=env)

        def backup(tag):
            before = dir_bytes(repo)
            out = run_checked(["borg", "create", f"{repo}::{tag}", src], env=env)
            after = dir_bytes(repo)
            bench.add(
                "borg",
                f"backup ({tag})",
                out.wall_s,
                out.cpu_s,
                after - before,
                after,
            )

        backup("cold")
        for i in range(1, INCR_ROUNDS + 1):
            apply_mutation(src, i, base_files)
            backup(f"incr{i}")

        actions = [
            lambda: run_checked(["borg", "prune", "--keep-last", str(PRUNE_KEEP), repo], env=env)
        ]
        # Borg reclaims space on compact (1.2+); include it when supported.
        compact_help = run_cmd(["borg", "compact", "--help"], env=env)
        if compact_help.rc == 0:
            actions.append(lambda: run_checked(["borg", "compact", repo], env=env))
            prune_label = f"prune + compact (keep {PRUNE_KEEP})"
        else:
            prune_label = f"prune (keep {PRUNE_KEEP}; compact unsupported)"
        before = dir_bytes(repo)
        wall, cpu, _ = timed_block(actions)
        after = dir_bytes(repo)
        bench.add("borg", prune_label, wall, cpu, after - before, after)

        verify_out, verify_args = _run_first_supported(
            [["borg", "check", "--verify-data", repo], ["borg", "check", repo]],
            env=env,
        )
        bench.add(
            "borg",
            "verify (check)",
            verify_out.wall_s,
            verify_out.cpu_s,
            0,
            dir_bytes(repo),
            notes=" ".join(verify_args[:2]),
        )

        dest = os.path.join(work, "borg-restored")
        os.makedirs(dest, exist_ok=True)
        restore = run_checked(
            ["borg", "extract", f"{repo}::incr{INCR_ROUNDS}"], env=env, cwd=dest
        )
        bench.add(
            "borg",
            "restore (latest)",
            restore.wall_s,
            restore.cpu_s,
            0,
            dir_bytes(repo),
        )
    except Exception as exc:  # noqa: BLE001
        bench.add("borg", "failed", notes=str(exc)[:240], measured=False, skipped=True)
        bench.skipped.append(f"borg: {exc}")


def bench_kopia(work, base_src, bench):
    if _competitor_version(bench, "kopia", ["--version"]) is None:
        return
    src = os.path.join(work, "kopia-src")
    shutil.copytree(base_src, src)
    repo = os.path.join(work, "kopia-repo")
    env = {**os.environ, "KOPIA_PASSWORD": "bench"}
    base_files = base_file_list(src)
    try:
        run_checked(
            [
                "kopia",
                "repo",
                "create",
                "filesystem",
                "--path",
                repo,
                "--override-hostname",
                "bench",
            ],
            env=env,
        )

        def backup(tag):
            before = dir_bytes(repo)
            out = run_checked(["kopia", "snapshot", "create", src], env=env)
            after = dir_bytes(repo)
            bench.add(
                "kopia",
                f"backup ({tag})",
                out.wall_s,
                out.cpu_s,
                after - before,
                after,
            )

        backup("cold")
        for i in range(1, INCR_ROUNDS + 1):
            apply_mutation(src, i, base_files)
            backup(f"incr{i}")

        expire_candidates = [
            ["kopia", "snapshot", "expire", "--all", "--keep-latest", str(PRUNE_KEEP)],
            ["kopia", "snapshot", "expire", "--keep-latest", str(PRUNE_KEEP)],
        ]
        expire_out, expire_args = _run_first_supported(expire_candidates, env=env)
        maint_candidates = [
            ["kopia", "maintenance", "run", "--full"],
            ["kopia", "maintenance", "run", "--full", "--safety=none"],
        ]
        before = dir_bytes(repo)
        wall0 = expire_out.wall_s
        cpu0 = expire_out.cpu_s
        maint_out, maint_args = _run_first_supported(maint_candidates, env=env)
        after = dir_bytes(repo)
        bench.add(
            "kopia",
            f"prune (expire keep-latest {PRUNE_KEEP} + maintenance)",
            wall0 + maint_out.wall_s,
            cpu0 + maint_out.cpu_s,
            after - before,
            after,
            notes=f"{' '.join(expire_args)}; {' '.join(maint_args)}",
        )

        verify_out, verify_args = _run_first_supported(
            [
                ["kopia", "snapshot", "verify"],
                ["kopia", "content", "verify"],
                ["kopia", "fs", "verify"],
            ],
            env=env,
        )
        bench.add(
            "kopia",
            "verify",
            verify_out.wall_s,
            verify_out.cpu_s,
            0,
            dir_bytes(repo),
            notes=" ".join(verify_args[:2]),
        )

        dest = os.path.join(work, "kopia-restored")
        restore = run_checked(["kopia", "restore", "latest", dest], env=env)
        bench.add(
            "kopia",
            "restore (latest)",
            restore.wall_s,
            restore.cpu_s,
            0,
            dir_bytes(repo),
        )
    except Exception as exc:  # noqa: BLE001
        bench.add("kopia", "failed", notes=str(exc)[:240], measured=False, skipped=True)
        bench.skipped.append(f"kopia: {exc}")


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------


def _fmt_bytes(value):
    sign = "-" if value < 0 else ""
    value = abs(int(value))
    if value >= 1024**3:
        return f"{sign}{value / 1024**3:.2f} GiB"
    if value >= 1024**2:
        return f"{sign}{value / 1024**2:.2f} MiB"
    if value >= 1024:
        return f"{sign}{value / 1024:.1f} KiB"
    return f"{sign}{value} B"


def _find_row(bench, tool, predicate):
    for row in bench.rows_for(tool):
        if not row["skipped"] and predicate(row):
            return row
    return None


def _summary_for(bench, tool):
    rows = bench.rows_for(tool)
    timed = [r for r in rows if r["measured"] and not r["skipped"]]
    cold = _find_row(bench, tool, lambda r: r["op"] == "backup (cold)")
    incr = [
        r
        for r in timed
        if r["op"].startswith("backup (incr")
    ]
    prune = next((r for r in timed if r["op"].startswith("prune")), None)
    verify = next((r for r in timed if r["op"].startswith("verify")), None)
    restore_full = _find_row(bench, tool, lambda r: r["op"] == "restore (latest)")
    restore_random = _find_row(
        bench, tool, lambda r: r["op"].startswith("restore (path")
    )
    incr_wall = sum(r["wall_s"] for r in incr)
    incr_cpu = sum(r["cpu_s"] for r in incr)
    incr_upload = sum(r["uploaded_bytes"] for r in incr)
    incr_after = incr[-1]["total_bytes"] if incr else (cold["total_bytes"] if cold else 0)
    ratio = (
        bench.logical_bytes / cold["total_bytes"]
        if cold and cold["total_bytes"]
        else None
    )
    return {
        "cold": cold,
        "incr": incr,
        "incr_wall": incr_wall,
        "incr_cpu": incr_cpu,
        "incr_upload": incr_upload,
        "incr_after": incr_after,
        "prune": prune,
        "verify": verify,
        "restore": restore_full,
        "restore_random": restore_random,
        "ratio": ratio,
    }


def _amp_rows(amp_rows, fmt, block):
    label = f"{block // 1024}K"
    return [
        r
        for r in amp_rows
        if r["format"] == fmt and r["block"] == label and r["measured"]
    ]


def acceptance_answers(bench, amp):
    answers = []
    amp_rows = amp["rows"]
    blocks = [128 * 1024, 512 * 1024, 1024 * 1024]

    # 1. Random access vs squashfs (bytes decompressed per useful byte).
    cold_pairs = []
    for block in blocks:
        sq = [
            r
            for r in _amp_rows(amp_rows, "squashfs-zstd15", block)
            if r["cache_state"] == "cold" and r["threads"] == 1
        ]
        lm = [
            r
            for r in _amp_rows(amp_rows, "limni-frames-model", block)
            if r["cache_state"] == "cold" and r["threads"] == 1
        ]
        if sq and lm:
            cold_pairs.append(
                f"{block // 1024}K: squashfs={sq[0]['amplification']:.1f}x, "
                f"limni-frames={lm[0]['amplification']:.1f}x"
            )
    engine_rows = [r for r in amp_rows if r["format"] == "limni-engine-lmsk" and r["measured"]]
    engine_note = ""
    if engine_rows:
        eng_cold = [
            r for r in engine_rows if r["cache_state"] == "cold" and r["threads"] == 1
        ]
        if eng_cold:
            engine_note = (
                f" Actual engine LMSK v2 slab: {eng_cold[0]['amplification']:.1f}x "
                f"at {eng_cold[0]['block']}."
            )
    if cold_pairs:
        answers.append(
            (
                "Beats squashfs on random access?",
                "Measured; matched-block-size amplification is identical by "
                "construction (both decompress one frame/block per cold 4 KiB "
                "read). " + "; ".join(cold_pairs) + ". Warm reads: 0x both sides. "
                "No matched-size random-access amplification advantage is shown by "
                "this harness; the differentiator is block/frame size." + engine_note,
                "measured",
            )
        )
    else:
        answers.append(
            (
                "Beats squashfs on random access?",
                "Pending — squashfs/seekable-frame amplification rows were skipped "
                f"({'; '.join(amp['skipped']) or 'tools absent'}).",
                "pending",
            )
        )

    # 2. Integrity.
    verify_row = _find_row(bench, "limnium", lambda r: r["op"] == "verify (full)")
    frames_row = _find_row(bench, "limnium", lambda r: r["op"].startswith("verify --frames"))
    if verify_row:
        frame_note = ""
        if frames_row:
            frame_note = f" Frame audit row: {frames_row['notes']}."
        answers.append(
            (
                "Beats squashfs on integrity?",
                f"Partial (Limnium side measured): full BLAKE3 verify {verify_row['notes']} "
                f"in {verify_row['wall_s']:.2f}s.{frame_note} SquashFS has no "
                "verify/repair path in this harness, so the comparison is pending.",
                "partial",
            )
        )
    else:
        answers.append(
            ("Beats squashfs on integrity?", "Pending — Limnium verify was not measured.", "pending")
        )

    # 3. Cloud restore.
    answers.append(
        (
            "Beats squashfs on cloud restore?",
            "Pending — this harness measures local on-disk restore only; no cloud "
            "provider or tier simulation is included (#2, #20–#22).",
            "pending",
        )
    )

    # 4. Competitive on create.
    lim = _summary_for(bench, "limnium")
    comp_tools = [t for t in ("restic", "borg", "kopia") if not tool_missing(t)]
    create_lines = []
    for tool in comp_tools:
        s = _summary_for(bench, tool)
        if s["cold"] and lim["cold"]:
            create_lines.append(
                f"{tool} cold {s['cold']['wall_s']:.2f}s/{s['cold']['cpu_s']:.2f}s CPU "
                f"vs Limnium {lim['cold']['wall_s']:.2f}s/{lim['cold']['cpu_s']:.2f}s; "
                f"incrementals: {tool} {s['incr_wall']:.2f}s vs Limnium "
                f"{lim['incr_wall']:.2f}s"
            )
    if create_lines and lim["cold"]:
        answers.append(
            (
                "Competitive on create?",
                "Measured: " + "; ".join(create_lines) + ".",
                "measured",
            )
        )
    elif lim["cold"]:
        answers.append(
            (
                "Competitive on create?",
                f"Pending — no competitor measured. Limnium cold create measured "
                f"{lim['cold']['wall_s']:.2f}s/{lim['cold']['cpu_s']:.2f}s CPU "
                f"({lim['cold']['notes']}); incrementals {lim['incr_wall']:.2f}s total.",
                "pending",
            )
        )
    else:
        answers.append(
            ("Competitive on create?", "Pending — no create measurement.", "pending")
        )

    # 5. Ratio within X%.
    ratio_lines = []
    for tool in comp_tools:
        s = _summary_for(bench, tool)
        if s["cold"] and lim["cold"] and s["cold"]["total_bytes"] and lim["cold"]["total_bytes"]:
            diff = (
                (lim["cold"]["total_bytes"] - s["cold"]["total_bytes"])
                / s["cold"]["total_bytes"]
                * 100.0
            )
            ratio_lines.append(
                f"{tool}: Limnium stored {lim['cold']['total_bytes']} B vs "
                f"{s['cold']['total_bytes']} B ({diff:+.1f}%)"
            )
    if ratio_lines:
        answers.append(
            (
                "Within X% on ratio?",
                "Measured on the same logical corpus (cold backup stored bytes): "
                + "; ".join(ratio_lines)
                + (
                    f". Limnium logical/stored = {lim['ratio']:.2f}x."
                    if lim["ratio"]
                    else "."
                ),
                "measured",
            )
        )
    else:
        answers.append(
            (
                "Within X% on ratio?",
                "Pending — no competitor stored bytes measured"
                + (
                    f"; Limnium logical/stored = {lim['ratio']:.2f}x "
                    f"({lim['cold']['total_bytes']} B stored for "
                    f"{bench.logical_bytes} B logical)."
                    if lim["ratio"]
                    else "."
                ),
                "pending",
            )
        )

    # 6. Prune cost.
    prune_lines = []
    for tool in comp_tools:
        s = _summary_for(bench, tool)
        if s["prune"] and lim["prune"]:
            prune_lines.append(
                f"{tool} {s['prune']['wall_s']:.2f}s/{s['prune']['cpu_s']:.2f}s CPU vs "
                f"Limnium {lim['prune']['wall_s']:.2f}s/{lim['prune']['cpu_s']:.2f}s"
            )
    if prune_lines and lim["prune"]:
        answers.append(
            (
                "Beats restic/kopia on prune cost?",
                "Measured: " + "; ".join(prune_lines) + ".",
                "measured",
            )
        )
    elif lim["prune"]:
        answers.append(
            (
                "Beats restic/kopia on prune cost?",
                f"Pending — no competitor prune measured; Limnium prune measured "
                f"{lim['prune']['wall_s']:.2f}s/{lim['prune']['cpu_s']:.2f}s CPU "
                f"({lim['prune']['notes']}).",
                "pending",
            )
        )
    else:
        answers.append(
            ("Beats restic/kopia on prune cost?", "Pending — prune was not measured.", "pending")
        )

    answers.append(
        (
            "Tier-native restore?",
            "Pending — no tiered storage classes or remote locator in this harness (#2).",
            "pending",
        )
    )
    answers.append(
        (
            "Cross-host dedup?",
            "Pending — single-host harness; multi-host registry is #7.",
            "pending",
        )
    )
    return answers


def _profile_summary(bench, name):
    """Profile-comparison row summary (#273) for `limnium[<name>]`."""
    tool = f"limnium[{name}]"
    cold = _find_row(bench, tool, lambda r: r["op"] == "backup (cold)")
    incr = [
        r
        for r in bench.rows_for(tool)
        if r["measured"] and not r["skipped"] and r["op"].startswith("backup (incr")
    ]
    restore = _find_row(bench, tool, lambda r: r["op"] == "restore (latest)")
    return {
        "cold": cold,
        "incr": incr,
        "incr_upload": sum(r["uploaded_bytes"] for r in incr),
        "restore": restore,
    }


def render_report(bench, amp, budget=None):
    lines = []
    lines.append("# Limnium benchmark report (#15)")
    lines.append("")
    lines.append(
        f"- Generated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
        f"(UTC) on {platform.platform()}"
    )
    lines.append(
        f"- Logical corpus: {bench.logical_bytes} B ({_fmt_bytes(bench.logical_bytes)}), "
        f"{INCR_ROUNDS} incremental mutation rounds, prune keep-latest {PRUNE_KEEP}"
    )
    lines.append(
        f"- Mutation model per round (env-configurable): modify {MUTATE_MODIFY} file(s) "
        f"× {MUTATE_MODIFY_BYTES} B, append {MUTATE_APPEND} × {MUTATE_APPEND_BYTES} B, "
        f"add {MUTATE_NEW} file(s) × {MUTATE_NEW_BYTES} B, delete {MUTATE_DELETE} "
        "previous-round file(s)"
    )
    lines.append(
        f"- Rounds: {ROUNDS} timed (+{WARMUP_ROUNDS} warm-up); engine "
        f"{bench.versions.get('limnifs-engine', 'unknown')}; default-profile overrides: "
        f"profile={PROFILE or 'default'}, chunk_kb={CHUNK_KB or 'default'}; "
        f"peak child RSS {_fmt_bytes(bench.peak_rss_bytes)}"
    )
    lines.append("")
    lines.append("## Methodology")
    lines.append("")
    lines.append(
        "- Multi-round variance (#304): each timed round runs on a fresh copy of "
        "the base corpus and a fresh vault; rows in Operation detail report the "
        "median of per-round values, and the table below reports per-phase samples, "
        "median, min–max and IQR. The regression gate flags a phase only when the "
        "median change exceeds the threshold AND the delta exceeds the larger IQR "
        "(noise band)."
    )
    lines.append(
        "- Every operation records wall time (monotonic), CPU-s (children rusage "
        "user+sys), **uploaded bytes** = change in on-disk repository/vault size for "
        "the operation (negative after prune), and **repo/vault bytes after** = total "
        "on-disk size."
    )
    lines.append(
        "- Limnium runs the same deterministic mutation sequence against the same "
        "logical corpus as each competitor; every tool gets a fresh copy of the base "
        "corpus. Unchanged/unchanged incremental carry-forward is Limnium's normal "
        "engine behavior."
    )
    lines.append(
        "- Competitor commands: restic `backup` / `forget --keep-last N --prune` / "
        "`check` / `restore latest`; borg `create` / `prune` (+ `compact` when "
        "supported) / `check --verify-data` (falls back to `check` if unsupported); "
        "kopia `snapshot create` / `snapshot expire --keep-latest N` + "
        "`maintenance run --full` / `snapshot verify` (alternates) / `restore latest`."
    )
    lines.append(
        "- Tool versions are pinned into this artifact; set `BENCH_PIN_<TOOL>` "
        "(e.g. `BENCH_PIN_RESTIC`) to a version substring to enforce an exact pin "
        "(mismatch is reported as skipped, never measured)."
    )
    lines.append(
        "- Absent tools are reported as skipped; no benchmark number is fabricated."
    )
    for note in bench.notes:
        lines.append(f"- {note}")
    lines.append("")

    lines.append("## Tool versions")
    lines.append("")
    lines.append("| tool | version / status |")
    lines.append("|---|---|")
    if not bench.versions:
        lines.append("| (none) | (no versions recorded) |")
    for tool in sorted(bench.versions):
        lines.append(f"| {tool} | {bench.versions[tool].replace('|', '/')} |")
    lines.append("")

    lines.append("## Acceptance-question answers (#15)")
    lines.append("")
    lines.append(
        "Only measured data is used for a verdict; unmeasured dimensions are marked "
        "**pending**."
    )
    lines.append("")
    lines.append("| acceptance question | answer | status |")
    lines.append("|---|---|---|")
    for question, answer, status in acceptance_answers(bench, amp):
        safe = answer.replace("|", "/").replace("\n", " ")
        lines.append(f"| {question} | {safe} | {status} |")
    lines.append("")

    lines.append("## Per-tool summary")
    lines.append("")
    lines.append(
        "| tool | cold backup (s / CPU-s) | incrementals total (s / CPU-s) | "
        "incr Δ bytes | prune (s / CPU-s) | verify (s) | restore latest (s) | "
        "cold stored bytes | logical/stored |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|")
    tools = ["limnium", "restic", "borg", "kopia"]
    for tool in tools:
        s = _summary_for(bench, tool)
        if not (s["cold"] or s["incr"] or s["prune"] or s["verify"] or s["restore"]):
            why = next(
                (item.split(": ", 1)[1] for item in bench.skipped if item.startswith(tool + ": ")),
                bench.versions.get(tool, "skipped"),
            )
            lines.append(f"| {tool} | skipped: {why} | | | | | | | |")
            continue
        cold = (
            f"{s['cold']['wall_s']:.2f} / {s['cold']['cpu_s']:.2f}"
            if s["cold"]
            else "—"
        )
        incr = (
            f"{s['incr_wall']:.2f} / {s['incr_cpu']:.2f} ({len(s['incr'])} rounds)"
            if s["incr"]
            else "—"
        )
        incr_delta = f"{s['incr_upload']} ({_fmt_bytes(s['incr_upload'])})" if s["incr"] else "—"
        prune = (
            f"{s['prune']['wall_s']:.2f} / {s['prune']['cpu_s']:.2f}"
            if s["prune"]
            else "—"
        )
        verify = f"{s['verify']['wall_s']:.2f}" if s["verify"] else "—"
        restore = f"{s['restore']['wall_s']:.2f}" if s["restore"] else "—"
        cold_bytes = s["cold"]["total_bytes"] if s["cold"] else 0
        ratio = f"{s['ratio']:.2f}x" if s["ratio"] else "—"
        lines.append(
            f"| {tool} | {cold} | {incr} | {incr_delta} | {prune} | {verify} | "
            f"{restore} | {cold_bytes} ({_fmt_bytes(cold_bytes)}) | {ratio} |"
        )
    lines.append("")

    lines.append("## Compression profile comparison (#273)")
    lines.append("")
    lines.append(
        f"Dedicated {PROFILE_COMPARE_MB} MiB snapshot corpus (same deterministic "
        f"generator), {PROFILE_COMPARE_ROUNDS} incremental mutation round(s), "
        "one vault per profile. `balanced` is the active-tier default; "
        "`archive` is the archive-tier (cold) default. The profile rows use "
        "their own `limnium[<profile>]` labels and are excluded from the "
        "regression gate's default-profile phases."
    )
    lines.append("")
    lines.append(
        "| profile | cold backup (s / CPU-s) | cold image bytes | incr rounds | "
        "incr Δ bytes | restore latest (s / CPU-s) |"
    )
    lines.append("|---|---|---|---|---|---|")
    for name in PROFILE_COMPARE_NAMES:
        s = _profile_summary(bench, name)
        if not (s["cold"] or s["incr"] or s["restore"]):
            why = next(
                (
                    item.split(": ", 1)[1]
                    for item in bench.skipped
                    if item.startswith(f"limnium[{name}]: ")
                ),
                "not measured",
            )
            lines.append(f"| {name} | skipped: {why} | | | | |")
            continue
        cold = (
            f"{s['cold']['wall_s']:.2f} / {s['cold']['cpu_s']:.2f}"
            if s["cold"]
            else "—"
        )
        cold_bytes = s["cold"]["total_bytes"] if s["cold"] else 0
        incr_n = len(s["incr"])
        incr_delta = (
            f"{s['incr_upload']} ({_fmt_bytes(s['incr_upload'])})" if incr_n else "—"
        )
        restore = (
            f"{s['restore']['wall_s']:.2f} / {s['restore']['cpu_s']:.2f}"
            if s["restore"]
            else "—"
        )
        lines.append(
            f"| {name} | {cold} | {cold_bytes} ({_fmt_bytes(cold_bytes)}) | "
            f"{incr_n} | {incr_delta} | {restore} |"
        )
    lines.append("")

    if bench.phase_stats:
        lines.append("## Variance (per phase, Limnium)")
        lines.append("")
        lines.append(
            "| phase | rounds | median s | min s | max s | IQR s | noise ±% | samples s |"
        )
        lines.append("|---|---|---|---|---|---|---|---|")
        for metric in sorted(bench.phase_stats):
            stats = bench.phase_stats[metric]
            noise_pct = (
                stats["iqr_s"] / stats["median_s"] * 100.0 if stats["median_s"] else 0.0
            )
            samples_text = ", ".join(f"{value:.3f}" for value in stats["samples_s"])
            lines.append(
                f"| {metric} | {stats['rounds']} | {stats['median_s']:.3f} | "
                f"{stats['min_s']:.3f} | {stats['max_s']:.3f} | {stats['iqr_s']:.3f} | "
                f"±{noise_pct:.1f}% | {samples_text} |"
            )
        lines.append("")

    lines.append("## Operation detail")
    lines.append("")
    lines.append(
        "| tool | operation | wall s | CPU s | peak RSS | uploaded/Δ bytes | "
        "repo/vault bytes after | notes |"
    )
    lines.append("|---|---|---|---|---|---|---|---|")
    for row in bench.rows:
        if row["skipped"]:
            lines.append(
                f"| {row['tool']} | {row['op']} | — | — | — | — | — | "
                f"{row['notes'].replace('|', '/')} |"
            )
            continue
        rss = row.get("peak_rss_bytes", 0)
        rss_text = _fmt_bytes(rss) if rss else "—"
        lines.append(
            f"| {row['tool']} | {row['op']} | {row['wall_s']:.2f} | "
            f"{row['cpu_s']:.2f} | {rss_text} | {row['uploaded_bytes']} "
            f"({_fmt_bytes(row['uploaded_bytes'])}) | {row['total_bytes']} "
            f"({_fmt_bytes(row['total_bytes'])}) | "
            f"{row['notes'].replace('|', '/')} |"
        )
    lines.append("")

    lines.append("## Cold random-file restore slab-fetch budget (#88)")
    lines.append("")
    lines.append(
        "Deterministic acceptance harness (`limnium-core` example `cold_restore_budget`, "
        "also gated by `limnium-core/tests/cold_restore_budget.rs` in the CLI CI test "
        "job). It builds a physically small fixture (128 files across 32 cold slabs) "
        "whose 10 TiB logical vault is simulated, moves every slab to a counting cold "
        "locator, and restores 100 seeded random files through the drill path while "
        "counting distinct cold slab fetches. Manifests/index must be read with zero "
        "cold-locator fetches."
    )
    lines.append("")
    if budget is None:
        lines.append("- not run")
    elif budget.get("skipped"):
        lines.append(f"- skipped: {budget.get('notes', 'unavailable')}")
    else:
        lines.append(
            "| files | seed | slab fetches | budget | within budget | "
            "manifest fetches | fixture files | fixture slabs | simulated vault bytes | "
            "rto ms | wall s | status |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
        lines.append(
            f"| {budget.get('files_selected', 0)} | {budget.get('seed', 0)} | "
            f"{budget.get('slab_fetches', 0)} | {budget.get('slab_budget', 0)} | "
            f"{'yes' if budget.get('within_budget') else 'no'} | "
            f"{budget.get('manifest_fetches', 0)} | {budget.get('fixture_files', 0)} | "
            f"{budget.get('fixture_slabs', 0)} | {budget.get('simulated_vault_bytes', 0)} | "
            f"{budget.get('rto_ms', 0)} | {budget.get('wall_ms', 0) / 1000.0:.2f} | "
            f"{'PASS' if budget.get('passed') else 'FAIL'} |"
        )
        lines.append("")
        notes = str(budget.get("notes", "")).replace("|", "/")
        if notes:
            lines.append(f"- {notes}")
    lines.append("")

    lines.append("## SquashFS amplification harness (#15 / limnifs/limnifs#281)")
    lines.append("")
    for note in amp["notes"]:
        lines.append(f"- {note}")
    lines.append("")
    lines.append(
        "| backend | block/frame size | threads | cache | reads | useful bytes | "
        "decompressed bytes | amplification (decompressed/useful) | wall s | measured | notes |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for row in amp["rows"]:
        amp_text = (
            f"{row['amplification']:.2f}x"
            if row["amplification"] is not None
            else "—"
        )
        lines.append(
            f"| {row['format']} | {row['block']} | {row['threads']} | "
            f"{row['cache_state']} | {row['reads']} | {row['useful_bytes']} | "
            f"{row['decompressed_bytes']} | {amp_text} | {row['wall_s']:.4f} | "
            f"{'yes' if row['measured'] else 'no (synthetic)'} | "
            f"{row['notes'].replace('|', '/')} |"
        )
    lines.append("")
    lines.append("### SquashFS harness tool versions")
    lines.append("")
    lines.append("| tool | version / status |")
    lines.append("|---|---|")
    for name, version in amp["versions"].items():
        lines.append(f"| {name} | {version or 'not installed — skipped'} |")
    lines.append("")

    lines.append("## Skipped / unavailable")
    lines.append("")
    if not bench.skipped and not amp["skipped"]:
        lines.append("- none")
    for item in bench.skipped:
        lines.append(f"- {item}")
    for item in amp["skipped"]:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


def hardware_info():
    """Best-effort hardware description for the committed results file."""
    info = {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
    }
    try:
        info["load_average"] = [round(value, 2) for value in os.getloadavg()]
    except (AttributeError, OSError):
        pass
    try:
        if (
            hasattr(os, "sysconf")
            and "SC_PAGE_SIZE" in os.sysconf_names
            and "SC_PHYS_PAGES" in os.sysconf_names
        ):
            info["memory_bytes"] = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (OSError, ValueError):
        pass
    try:
        if platform.system() == "Darwin":
            out = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
            if out.rc == 0 and out.stdout.strip():
                info["cpu_model"] = out.stdout.strip()
        elif platform.system() == "Linux":
            with open("/proc/cpuinfo", encoding="utf-8") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        info["cpu_model"] = line.split(":", 1)[1].strip()
                        break
    except OSError:
        pass
    return info


def results_json(bench, amp, budget):
    """Structured counterpart of the markdown report (#199): same rows,
    hardware, tool versions, and configuration so a regression gate and
    the website can consume it without parsing markdown."""
    now = time.gmtime()
    return {
        "version": 2,
        "kind": "limnium-vault-bench",
        "date": time.strftime("%Y-%m-%d", now),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", now),
        "config": {
            "corpus_mb": CORPUS_MB,
            "incr_rounds": INCR_ROUNDS,
            "prune_keep": PRUNE_KEEP,
            "verify_sample": VERIFY_SAMPLE,
            "logical_bytes": bench.logical_bytes,
            "rounds": ROUNDS,
            "warmup_rounds": WARMUP_ROUNDS,
            "chunk_kb": CHUNK_KB,
            "profile": PROFILE,
            "engine_version": bench.versions.get("limnifs-engine"),
            "mutation": {
                "modify": MUTATE_MODIFY,
                "modify_bytes": MUTATE_MODIFY_BYTES,
                "append": MUTATE_APPEND,
                "append_bytes": MUTATE_APPEND_BYTES,
                "new": MUTATE_NEW,
                "new_bytes": MUTATE_NEW_BYTES,
                "delete": MUTATE_DELETE,
            },
            "profile_compare": {
                "corpus_mb": PROFILE_COMPARE_MB,
                "incr_rounds": PROFILE_COMPARE_ROUNDS,
                "profiles": PROFILE_COMPARE_NAMES,
            },
        },
        "hardware": hardware_info(),
        "tools": {
            "bench": bench.versions,
            "squashfs_amp": amp.get("versions", {}),
        },
        "rows": bench.rows,
        "phase_samples": bench.phase_samples,
        "phase_stats": bench.phase_stats,
        "peak_child_rss_bytes": bench.peak_rss_bytes,
        "notes": bench.notes,
        "skipped": bench.skipped + amp.get("skipped", []),
        "cold_restore_budget": budget,
        "squashfs_amp": {
            "rows": amp.get("rows", []),
            "versions": amp.get("versions", {}),
            "notes": amp.get("notes", []),
            "corpus_bytes": amp.get("corpus_bytes", 0),
            "skipped": amp.get("skipped", []),
        },
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    if not os.path.exists(limnium):
        sys.exit(
            f"limnium binary not found at {limnium} — run `cargo build --release -p limnium-cli`"
        )
    work = tempfile.mkdtemp(prefix="limnium-bench-")
    try:
        base_src = os.path.join(work, "base-src")
        bench = Bench()
        bench.logical_bytes = seed_corpus(base_src, CORPUS_MB)
        bench_limnium(work, base_src, bench)
        bench_limnium_profiles(work, bench)
        bench_limnium_encryption(work, base_src, bench)
        bench_restic(work, base_src, bench)
        bench_borg(work, base_src, bench)
        bench_kopia(work, base_src, bench)
        if SKIP_EXTRAS:
            budget = {"skipped": True, "notes": "skipped via BENCH_SKIP_EXTRAS=1"}
            amp = {
                "rows": [],
                "versions": {},
                "notes": [],
                "skipped": ["skipped via BENCH_SKIP_EXTRAS=1"],
                "corpus_bytes": 0,
            }
        else:
            print("vault workloads done; running cold restore budget harness", flush=True)
            budget = cold_restore_budget()
            print("running squashfs amplification harness", flush=True)
            try:
                amp = squashfs_amp.run(limnium_bin=limnium)
            except Exception as exc:  # noqa: BLE001 - record harness failure honestly
                amp = {
                    "rows": [],
                    "versions": {},
                    "notes": [],
                    "skipped": [f"squashfs amplification harness failed: {exc}"],
                    "corpus_bytes": 0,
                }
        report = render_report(bench, amp, budget)
        out_dir = (
            os.environ.get("BENCH_OUT_DIR")
            or os.environ.get("RUNNER_TEMP")
            or os.getcwd()
        )
        os.makedirs(out_dir, exist_ok=True)
        report_path = os.path.join(out_dir, REPORT_NAME)
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report + "\n")
        json_path = os.environ.get("BENCH_JSON_OUT") or os.path.join(
            out_dir, "bench_results.json"
        )
        json_dir = os.path.dirname(os.path.abspath(json_path))
        os.makedirs(json_dir, exist_ok=True)
        payload = results_json(bench, amp, budget)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, sort_keys=True)
            f.write("\n")
        print(report)
        print(f"\nreport written to {report_path}")
        print(f"results JSON written to {json_path}")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as f:
                f.write(report + "\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
