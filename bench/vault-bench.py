#!/usr/bin/env python3
"""Vault benchmark suite (#15).

Measures Limnium's backup (cold + incremental), restore, sampled verify,
and prune on fixed synthetic corpora, plus write amplification (logical
bytes vs stored bytes). When a competitor binary (restic, borg, kopia) is
on PATH, the same corpus is run through it for comparison rows; tools
that are absent are reported as skipped, never fabricated.

Output: a markdown table on stdout and (when set) $GITHUB_STEP_SUMMARY.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

CORPUS_MB = int(os.environ.get("BENCH_CORPUS_MB", "256"))
INCR_ROUNDS = int(os.environ.get("BENCH_INCR_ROUNDS", "6"))
VERIFY_SAMPLE = int(os.environ.get("BENCH_VERIFY_SAMPLE", "256"))
PRUNE_KEEP = int(os.environ.get("BENCH_PRUNE_KEEP", "3"))

limnium = shutil.which("limnium") or os.path.join(
    os.getcwd(), "target", "release", "limnium"
)
if not os.path.exists(limnium):
    sys.exit(f"limnium binary not found at {limnium} — run `cargo build --release -p limnium-cli`")

MB = 1024 * 1024


def seed_corpus(src: str) -> int:
    """Deterministic mixed corpus: compressible text + incompressible noise."""
    rng_state = 12345

    def noise(n: int) -> bytes:
        nonlocal rng_state
        out = bytearray(n)
        for i in range(n):
            rng_state = (rng_state * 1103515245 + 12345) & 0x7FFFFFFF
            out[i] = rng_state & 0xFF
        return bytes(out)

    text_unit = (b"the quick brown fox jumps over the lazy dog. " * 24_000)[: MB]
    os.makedirs(src, exist_ok=True)
    written = 0
    files = 0
    while written < CORPUS_MB * MB:
        for name, blob in (("text", text_unit), ("noise", noise(MB))):
            with open(os.path.join(src, f"{name}{files:03d}.bin"), "wb") as f:
                f.write(blob)
            written += len(blob)
            files += 1
    return written


def timed(fn):
    start = time.monotonic()
    result = fn()
    return time.monotonic() - start, result


class Bench:
    def __init__(self):
        self.rows = []

    def add(self, tool, op, secs, extra=""):
        self.rows.append((tool, op, secs, extra))

    def markdown(self):
        lines = [
            f"## Vault benchmark (#15) — corpus {CORPUS_MB} MB, {INCR_ROUNDS} incremental rounds",
            "",
            "| tool | operation | time | notes |",
            "|---|---|---|---|",
        ]
        for tool, op, secs, extra in self.rows:
            lines.append(f"| {tool} | {op} | {secs:.2f}s | {extra} |")
        return "\n".join(lines)


def bench_limnium(work: str, src: str, logical_bytes: int, bench: Bench):
    vault = os.path.join(work, "vault")
    env = {**os.environ, "LIMNIUM_VAULT": vault}

    def run(*args):
        out = subprocess.run(
            [limnium, *args], env=env, capture_output=True, text=True
        )
        if out.returncode != 0:
            sys.exit(f"`limnium {' '.join(args)}` failed: {out.stderr}")
        return out.stdout

    run("init")

    secs, entry = timed(
        lambda: json.loads(
            run("backup", src, "--tag", "cold", "--json")
        )
    )
    bench.add("limnium", "backup (cold)", secs, f"{entry['new_slabs']} new slab(s)")

    secs, _ = timed(lambda: run("backup", src, "--tag", "incr0", "--json"))
    bench.add("limnium", "backup (unchanged)", secs, "carry-forward, zero content read")

    edits = 0
    start = time.monotonic()
    for i in range(INCR_ROUNDS):
        path = os.path.join(src, "text000.bin")
        data = bytearray(open(path, "rb").read())
        data[len(data) // 2 : len(data) // 2 + 2048] = b"E" * 2048
        open(path, "wb").write(bytes(data))
        edits += 1
        run("backup", src, "--tag", f"incr{i + 1}", "--json")
    bench.add(
        "limnium",
        f"backup x{INCR_ROUNDS} (2 KB edit each)",
        time.monotonic() - start,
        f"{edits} small edits between snapshots",
    )

    status = json.loads(run("status", "--json"))
    stored = status.get("slab_bytes", 0)
    amp = logical_bytes / stored if stored else 0
    bench.add("limnium", "write amplification", 0.0, f"{amp:.2f}x logical/stored ({stored} B stored)")

    dest = os.path.join(work, "restored")
    latest = status["latest"]["seq"]
    secs, _ = timed(lambda: run("restore", str(latest), "--to", dest))
    bench.add("limnium", "restore (latest)", secs)

    secs, _ = timed(lambda: run("verify", "--sample", str(VERIFY_SAMPLE), "--json"))
    bench.add("limnium", f"verify (sample {VERIFY_SAMPLE})", secs)

    secs, _ = timed(
        lambda: run("prune", "--dry-run", "--keep-latest", str(PRUNE_KEEP), "--json")
    )
    bench.add("limnium", f"prune --dry-run (keep {PRUNE_KEEP})", secs)


def has(binary: str) -> bool:
    return shutil.which(binary) is not None


def bench_restic(work: str, src: str, bench: Bench):
    if not has("restic"):
        bench.add("restic", "-", 0.0, "not installed — skipped")
        return
    repo = os.path.join(work, "restic-repo")
    env = {
        **os.environ,
        "RESTIC_REPOSITORY": repo,
        "RESTIC_PASSWORD": "bench",
    }

    def run(*args):
        out = subprocess.run(["restic", *args], env=env, capture_output=True, text=True)
        if out.returncode != 0:
            raise RuntimeError(out.stderr.strip()[:200])

    try:
        run("init")
        secs, _ = timed(lambda: run("backup", src))
        bench.add("restic", "backup (cold)", secs)
        secs, _ = timed(lambda: run("backup", src))
        bench.add("restic", "backup (unchanged)", secs)
        secs, _ = timed(lambda: run("restore", "latest", "--target", os.path.join(work, "restic-out")))
        bench.add("restic", "restore (latest)", secs)
    except RuntimeError as e:
        bench.add("restic", "-", 0.0, f"failed: {e}")


def bench_borg(work: str, src: str, bench: Bench):
    if not has("borg"):
        bench.add("borg", "-", 0.0, "not installed — skipped")
        return
    repo = os.path.join(work, "borg-repo")
    env = {**os.environ, "BORG_PASSPHRASE": "", "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "yes"}

    def run(*args):
        out = subprocess.run(["borg", *args], env=env, capture_output=True, text=True)
        if out.returncode != 0:
            raise RuntimeError((out.stderr or out.stdout).strip()[:200])

    try:
        run("init", "-e", "none", repo)
        secs, _ = timed(lambda: run("create", f"{repo}::cold", src))
        bench.add("borg", "backup (cold)", secs)
        secs, _ = timed(lambda: run("create", f"{repo}::incr0", src))
        bench.add("borg", "backup (unchanged)", secs)
        secs, _ = timed(lambda: run("extract", "--list", f"{repo}::incr0"))
        bench.add("borg", "extract (list-only)", secs)
    except RuntimeError as e:
        bench.add("borg", "-", 0.0, f"failed: {e}")


def bench_kopia(work: str, src: str, bench: Bench):
    if not has("kopia"):
        bench.add("kopia", "-", 0.0, "not installed — skipped")
        return
    repo = os.path.join(work, "kopia-repo")
    env = {**os.environ, "KOPIA_PASSWORD": "bench"}

    def run(*args):
        out = subprocess.run(["kopia", *args], env=env, capture_output=True, text=True)
        if out.returncode != 0:
            raise RuntimeError((out.stderr or out.stdout).strip()[:200])

    try:
        run("repo", "create", "filesystem", "--path", repo, "--override-hostname", "bench")
        secs, _ = timed(lambda: run("snapshot", "create", src))
        bench.add("kopia", "backup (cold)", secs)
        secs, _ = timed(lambda: run("snapshot", "create", src))
        bench.add("kopia", "backup (unchanged)", secs)
        secs, _ = timed(lambda: run("restore", "latest", os.path.join(work, "kopia-out")))
        bench.add("kopia", "restore (latest)", secs)
    except RuntimeError as e:
        bench.add("kopia", "-", 0.0, f"failed: {e}")


def main() -> None:
    work = tempfile.mkdtemp(prefix="limnium-bench-")
    src = os.path.join(work, "src")
    logical_bytes = seed_corpus(src)
    bench = Bench()
    bench_limnium(work, src, logical_bytes, bench)
    bench_restic(work, src, bench)
    bench_borg(work, src, bench)
    bench_kopia(work, src, bench)

    table = bench.markdown()
    print(table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(table + "\n")
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
