#!/usr/bin/env python3
"""10k-snapshot product soak (#17).

Creates 10,000 CLI snapshots of a small fixture tree in one vault, then
asserts the product contract at scale: listing/lookup, status, sampled
verify, full restore, random single-file restore, prune, and analyze all
finish inside fixed time budgets. The timings land in
$GITHUB_STEP_SUMMARY (and an artifact) so regressions are visible, not
just red/green.

Acceptance coverage (#17):
* random-file restore from an arbitrary old snapshot touches only that
  snapshot's manifest + the file's drops (measured via
  `restore --path`, asserted to materialize exactly one file);
* per-snapshot listing/lookup is one manifest read (measured via
  `consolidate analyze --seq`, since the CLI has no `ls` yet — a
  separate PR adds `limnium ls`);
* prune over 10k snapshots completes without walking chains (flat
  model: refcount over parsed manifests only), then post-prune verify
  and restore stay byte-exact.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROUNDS = int(os.environ.get("SOAK_ROUNDS", "10000"))
PRUNE_KEEP = int(os.environ.get("SOAK_KEEP", "100"))
DEFAULT_BUDGETS = {
    "SOAK_BUDGET_LIST": 60.0,
    "SOAK_BUDGET_STATUS": 60.0,
    "SOAK_BUDGET_VERIFY": 60.0,
    "SOAK_BUDGET_RESTORE": 120.0,
    "SOAK_BUDGET_RESTORE_FILE": 30.0,
    "SOAK_BUDGET_LIST_SNAPSHOT": 30.0,
    "SOAK_BUDGET_ANALYZE": 300.0,
    "SOAK_BUDGET_PRUNE": 60.0,
    "SOAK_BUDGET_PRUNE_APPLY": 180.0,
    "SOAK_BUDGET_VERIFY_POST": 120.0,
}

limnium = shutil.which("limnium")
if limnium is None:
    limnium = os.path.join(os.getcwd(), "target", "release", "limnium")
if not os.path.exists(limnium):
    sys.exit(f"limnium binary not found at {limnium}")

work = tempfile.mkdtemp(prefix="limnium-soak-")
vault = os.path.join(work, "vault")
src = os.path.join(work, "src")
os.makedirs(os.path.join(src, "sub"))
env = {**os.environ, "LIMNIUM_VAULT": vault}
BASE_BYTES = 65_536
NOTES = b"nested fixture\n"


def tick_payload(round_no):
    # > inline threshold so every snapshot writes a fresh content drop
    # (prune then exercises real drop refcounting, not just manifests).
    return (f"tick {round_no}\n" * 600).encode()


def run(*args, check=True, capture=False, quiet=False):
    stdout = subprocess.DEVNULL if quiet and not capture else None
    out = subprocess.run(
        [limnium, *args],
        env=env,
        capture_output=capture,
        stdout=stdout if not capture else None,
        text=capture,
    )
    if check and out.returncode != 0:
        sys.exit(f"`limnium {' '.join(args)}` failed: {out.stderr}")
    return out


def _budget(budget_env):
    return float(os.environ.get(budget_env, DEFAULT_BUDGETS[budget_env]))


def timed(budget_env, *args):
    budget = _budget(budget_env)
    start = time.monotonic()
    run(*args, quiet=True)
    elapsed = time.monotonic() - start
    ok = elapsed <= budget
    return elapsed, budget, ok


def timed_json(budget_env, *args):
    """Run a --json command, time it, and parse its stdout."""
    budget = _budget(budget_env)
    start = time.monotonic()
    out = run(*args, capture=True)
    elapsed = time.monotonic() - start
    try:
        value = json.loads(out.stdout)
    except json.JSONDecodeError as exc:
        sys.exit(f"`limnium {' '.join(args)}` did not return JSON: {exc}: {out.stdout[:200]}")
    return elapsed, budget, elapsed <= budget, value, out


def expected_base(seq):
    """base.bin content at snapshot `seq` (fixture rewrites it at 10)."""
    return (b"b" if seq >= 10 else b"a") * BASE_BYTES


rows = []

# --- fixture ---------------------------------------------------------
with open(os.path.join(src, "base.bin"), "wb") as f:
    f.write(b"a" * BASE_BYTES)
with open(os.path.join(src, "sub", "notes.txt"), "wb") as f:
    f.write(NOTES)

run("init")

# --- 10k snapshots ---------------------------------------------------
start = time.monotonic()
for i in range(1, ROUNDS + 1):
    with open(os.path.join(src, "tick.txt"), "wb") as f:
        f.write(tick_payload(i))
    if i % 10 == 0:
        with open(os.path.join(src, "base.bin"), "wb") as f:
            f.write(b"b" * BASE_BYTES)
    run("backup", src, "--tag", "soak", "--json", quiet=True)
backup_secs = time.monotonic() - start

# Deterministic snapshot samples spanning the vault's age.
sample_seqs = sorted(
    {
        max(1, min(ROUNDS, n))
        for n in (1, ROUNDS // 4, ROUNDS // 2, (3 * ROUNDS) // 4, ROUNDS)
    }
)

# --- scale assertions -------------------------------------------------
elapsed, budget, ok = timed("SOAK_BUDGET_LIST", "snapshots", "--json")
count = len(json.loads(run("snapshots", "--json", capture=True).stdout))
if count != ROUNDS:
    sys.exit(f"expected {ROUNDS} snapshots, found {count}")
rows.append(("snapshots list", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

elapsed, budget, ok = timed("SOAK_BUDGET_STATUS", "status", "--json")
rows.append(("status", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

elapsed, budget, ok = timed("SOAK_BUDGET_VERIFY", "verify", "--sample", "256", "--json")
rows.append(("verify --sample 256", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

elapsed, budget, ok = timed(
    "SOAK_BUDGET_RESTORE", "restore", str(ROUNDS), "--to", os.path.join(work, "restored")
)
rows.append(("restore latest", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

# --- random-file restore: O(1) manifest lookup at any snapshot age ----
for seq in sample_seqs:
    dest = os.path.join(work, f"rand-{seq}")
    elapsed, budget, ok, report, _ = timed_json(
        "SOAK_BUDGET_RESTORE_FILE",
        "restore",
        str(seq),
        "--path",
        "base.bin",
        "--to",
        dest,
        "--json",
    )
    if report.get("files") != 1 or report.get("bytes") != BASE_BYTES:
        sys.exit(
            f"random-file restore @{seq} expected 1 file / {BASE_BYTES} B, got {report}"
        )
    if sorted(os.listdir(dest)) != ["base.bin"]:
        sys.exit(f"random-file restore @{seq} materialized extra entries: {os.listdir(dest)}")
    if open(os.path.join(dest, "base.bin"), "rb").read() != expected_base(seq):
        sys.exit(f"random-file restore @{seq} content mismatch")
    rows.append(
        (
            f"restore --path base.bin @{seq}",
            f"{elapsed:.2f}s (budget {budget:.0f}s), 1 file / {BASE_BYTES} B (O(1) manifest+drops)",
            ok,
        )
    )

# Subtree path restore (one snapshot manifest, one subtree listing).
mid_seq = sample_seqs[len(sample_seqs) // 2]
sub_dest = os.path.join(work, "rand-sub")
elapsed, budget, ok, report, _ = timed_json(
    "SOAK_BUDGET_RESTORE_FILE",
    "restore",
    str(mid_seq),
    "--path",
    "sub",
    "--to",
    sub_dest,
    "--json",
)
if report.get("files") != 1 or open(os.path.join(sub_dest, "notes.txt"), "rb").read() != NOTES:
    sys.exit(f"subtree restore @{mid_seq} mismatch: {report}")
rows.append(
    (
        f"restore --path sub @{mid_seq}",
        f"{elapsed:.2f}s (budget {budget:.0f}s), 1 file (subtree listing)",
        ok,
    )
)

# --- per-snapshot listing/lookup: one manifest read, no `ls` CLI yet ---
for seq in (sample_seqs[0], mid_seq, sample_seqs[-1]):
    elapsed, budget, ok, report, _ = timed_json(
        "SOAK_BUDGET_LIST_SNAPSHOT",
        "consolidate",
        "analyze",
        "--seq",
        str(seq),
        "--json",
    )
    if report.get("snapshots_scanned") != 1:
        sys.exit(f"single-snapshot listing @{seq} scanned {report.get('snapshots_scanned')} manifests")
    if report.get("files_scanned") != 3:
        sys.exit(
            f"single-snapshot listing @{seq} expected 3 files, got {report.get('files_scanned')}"
        )
    rows.append(
        (
            f"snapshot listing (analyze --seq {seq})",
            f"{elapsed:.2f}s (budget {budget:.0f}s), 1 manifest / 3 files",
            ok,
        )
    )

elapsed, budget, ok = timed("SOAK_BUDGET_ANALYZE", "consolidate", "analyze", "--json")
rows.append(("consolidate analyze", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

elapsed, budget, ok = timed(
    "SOAK_BUDGET_PRUNE", "prune", "--dry-run", "--keep-latest", str(PRUNE_KEEP), "--json"
)
rows.append(("prune --dry-run", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

# --- prune over 10k snapshots: no chain walk (flat manifests) ---------
elapsed, budget, ok, pruned, _ = timed_json(
    "SOAK_BUDGET_PRUNE_APPLY",
    "prune",
    "--keep-latest",
    str(PRUNE_KEEP),
    "--json",
)
expected_pruned = ROUNDS - PRUNE_KEEP
if pruned.get("pruned_snapshots") != expected_pruned:
    sys.exit(f"prune expected {expected_pruned} pruned snapshots, got {pruned}")
if pruned.get("pruned_manifests") != expected_pruned:
    sys.exit(f"prune expected {expected_pruned} pruned manifests, got {pruned}")
rows.append(
    (
        f"prune apply (keep {PRUNE_KEEP}, {expected_pruned} snapshots)",
        f"{elapsed:.1f}s (budget {budget:.0f}s), reclaimed {pruned.get('reclaimed_bytes', 0)} B "
        f"({pruned.get('dead_slabs', 0)} slabs), flat no-chain-walk",
        ok,
    )
)

kept = json.loads(run("snapshots", "--json", capture=True).stdout)
if len(kept) != PRUNE_KEEP:
    sys.exit(f"expected {PRUNE_KEEP} snapshots after prune, found {len(kept)}")
manifests = [
    name
    for name in os.listdir(os.path.join(vault, "snapshots"))
    if name.endswith(".lim")
]
if len(manifests) != PRUNE_KEEP:
    sys.exit(f"expected {PRUNE_KEEP} manifest files after prune, found {len(manifests)}")

# --- post-prune integrity ----------------------------------------------
elapsed, budget, ok, verify_report, _ = timed_json(
    "SOAK_BUDGET_VERIFY_POST", "verify", "--json"
)
failed = verify_report.get("failed", [])
if any(isinstance(failed, list) and failed) or (
    isinstance(failed, int) and failed
):
    sys.exit(f"post-prune verify failed: {verify_report}")
rows.append(("verify (post-prune, full)", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

final_dir = os.path.join(work, "final")
elapsed, budget, ok, restore_report, _ = timed_json(
    "SOAK_BUDGET_RESTORE", "restore", str(ROUNDS), "--to", final_dir, "--json"
)
if open(os.path.join(final_dir, "base.bin"), "rb").read() != expected_base(ROUNDS):
    sys.exit("restored base.bin does not match the fixture")
if open(os.path.join(final_dir, "tick.txt"), "rb").read() != tick_payload(ROUNDS):
    sys.exit("restored tick.txt does not match the latest snapshot")
if open(os.path.join(final_dir, "sub", "notes.txt"), "rb").read() != NOTES:
    sys.exit("restored sub/notes.txt does not match the fixture")
rows.append(("restore latest (post-prune)", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

# --- summary -----------------------------------------------------------
lines = [
    "## 10k-snapshot soak (#17)",
    "",
    "| check | result |",
    "|---|---|",
    f"| backups created | {ROUNDS} in {backup_secs:.0f}s |",
]
for name, result, ok in rows:
    lines.append(f"| {name} | {result} |")
lines.append("| post-prune verify | 0 failed |")
lines.append("| restore byte-exact | yes |")
lines.append(
    "| acceptance | random-file restore materializes 1 file; snapshot listing "
    "reads 1 manifest; prune completed without walking chains |"
)
lines.append("")

summary = "\n".join(lines)
summary_path = os.path.join(
    os.environ.get("RUNNER_TEMP", work), "soak-summary.md"
)
with open(summary_path, "w") as f:
    f.write(summary)
print(summary)

step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
if step_summary:
    with open(step_summary, "a") as f:
        f.write(summary)

if not all(ok for _, _, ok in rows):
    sys.exit("one or more scale budgets exceeded")
