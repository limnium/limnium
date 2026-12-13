#!/usr/bin/env python3
"""10k-snapshot product soak (#17).

Creates 10,000 CLI snapshots of a small fixture tree in one vault, then
asserts the product contract at scale: listing, status, sampled verify,
restore, analyze, and prune all finish inside fixed time budgets. The
timings land in $GITHUB_STEP_SUMMARY (and an artifact) so regressions
are visible, not just red/green.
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
    "SOAK_BUDGET_ANALYZE": 300.0,
    "SOAK_BUDGET_PRUNE": 60.0,
}

limnium = shutil.which("limnium")
if limnium is None:
    limnium = os.path.join(os.getcwd(), "target", "release", "limnium")
if not os.path.exists(limnium):
    sys.exit(f"limnium binary not found at {limnium}")

work = tempfile.mkdtemp(prefix="limnium-soak-")
vault = os.path.join(work, "vault")
src = os.path.join(work, "src")
os.makedirs(src)
env = {**os.environ, "LIMNIUM_VAULT": vault}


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


def timed(budget_env, *args):
    budget = float(os.environ.get(budget_env, DEFAULT_BUDGETS[budget_env]))
    start = time.monotonic()
    run(*args, quiet=True)
    elapsed = time.monotonic() - start
    ok = elapsed <= budget
    return elapsed, budget, ok


rows = []

# --- fixture ---------------------------------------------------------
with open(os.path.join(src, "base.bin"), "w") as f:
    f.write("a" * 65_536)

run("init")

# --- 10k snapshots ---------------------------------------------------
start = time.monotonic()
for i in range(1, ROUNDS + 1):
    with open(os.path.join(src, "tick.txt"), "w") as f:
        f.write(str(i))
    if i % 10 == 0:
        with open(os.path.join(src, "base.bin"), "w") as f:
            f.write("b" * 65_536)
    run("backup", src, "--tag", "soak", "--json", quiet=True)
backup_secs = time.monotonic() - start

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

elapsed, budget, ok = timed("SOAK_BUDGET_ANALYZE", "consolidate", "analyze", "--json")
rows.append(("consolidate analyze", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

elapsed, budget, ok = timed(
    "SOAK_BUDGET_PRUNE", "prune", "--dry-run", "--keep-latest", str(PRUNE_KEEP), "--json"
)
rows.append(("prune --dry-run", f"{elapsed:.1f}s (budget {budget:.0f}s)", ok))

# --- post-soak integrity ----------------------------------------------
run("prune", "--keep-latest", str(PRUNE_KEEP))
run("verify")
run("restore", str(ROUNDS), "--to", os.path.join(work, "final"))
same = (
    open(os.path.join(work, "final", "base.bin")).read()
    == open(os.path.join(src, "base.bin")).read()
)
if not same:
    sys.exit("restored base.bin does not match the fixture")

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
