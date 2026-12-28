#!/usr/bin/env python3
"""Vault benchmark regression gate (#199).

Compares a fresh `vault-bench.py` JSON result against the newest committed
baseline in `bench/results/` and reports any Limnium phase whose wall time
(throughput phases) or restore latency regressed by more than the threshold
(default 10%). Competitor rows are ignored by the gate; they are curated data
for the website table.

Usage:
  python3 bench/compare_results.py CANDIDATE.json \\
      [--baseline BASELINE.json | --baseline-dir bench/results] \\
      [--threshold 0.10] [--json-out out.json] [--markdown-out out.md] [--fail]

Exit code: 0 when no regression (or missing metrics), 1 with `--fail` when a
regression is found.
"""

import argparse
import glob
import json
import os
import sys

DEFAULT_THRESHOLD = 0.10

# (metric name, predicate over the normalized operation label)
PHASE_METRICS = [
    ("backup_cold_s", lambda op: op == "backup (cold)"),
    ("backup_incremental_total_s", lambda op: op.startswith("backup (incr")),
    ("verify_full_s", lambda op: op.startswith("verify (full)")),
    ("prune_s", lambda op: op.startswith("prune")),
    ("restore_path_s", lambda op: op.startswith("restore (path")),
    ("restore_latest_s", lambda op: op == "restore (latest)"),
]


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def latest_baseline(directory, exclude=None):
    exclude_real = os.path.realpath(exclude) if exclude else None
    candidates = []
    for path in sorted(glob.glob(os.path.join(directory, "*.json"))):
        if os.path.realpath(path) == exclude_real:
            continue
        candidates.append(path)
    if not candidates:
        raise SystemExit(f"no baseline JSON found in {directory}")
    return candidates[-1]


def phase_totals(result):
    """Map phase metric name -> wall seconds summed over matching measured rows."""
    rows = result.get("rows", [])
    totals = {}
    for metric, matches in PHASE_METRICS:
        value = 0.0
        count = 0
        for row in rows:
            if row.get("tool") != "limnium":
                continue
            if not row.get("measured", True) or row.get("skipped", False):
                continue
            op = str(row.get("op", ""))
            if matches(op):
                value += float(row.get("wall_s", 0.0) or 0.0)
                count += 1
        totals[metric] = (value, count)
    return totals


def config_comparable(candidate, baseline):
    """True when corpus size, incremental rounds and mutation model match."""
    def key(result):
        cfg = result.get("config") or {}
        return (
            cfg.get("corpus_mb"),
            cfg.get("incr_rounds"),
            cfg.get("prune_keep"),
            json.dumps(cfg.get("mutation"), sort_keys=True),
        )

    return key(candidate) == key(baseline)


def compare(candidate, baseline, threshold):
    if not config_comparable(candidate, baseline):
        return {
            "ok": True,
            "threshold": threshold,
            "candidate_date": candidate.get("date"),
            "baseline_date": baseline.get("date"),
            "metrics": [],
            "missing": [
                "config mismatch (corpus_mb/incr_rounds/prune_keep/mutation differ); not comparable"
            ],
            "regressions": [],
        }
    cand_totals = phase_totals(candidate)
    base_totals = phase_totals(baseline)
    metrics = []
    missing = []
    regressions = []
    for metric, _ in PHASE_METRICS:
        base_s, base_n = base_totals[metric]
        cand_s, cand_n = cand_totals[metric]
        if base_n == 0 or base_s <= 0:
            missing.append(f"{metric}: baseline has no measured row")
            continue
        if cand_n == 0:
            missing.append(f"{metric}: candidate has no measured row")
            continue
        change = (cand_s - base_s) / base_s
        is_regression = change > threshold
        entry = {
            "metric": metric,
            "baseline_s": round(base_s, 6),
            "candidate_s": round(cand_s, 6),
            "change_pct": round(change * 100.0, 2),
            "baseline_rows": base_n,
            "candidate_rows": cand_n,
            "regression": is_regression,
        }
        metrics.append(entry)
        if is_regression:
            regressions.append(entry)
    return {
        "ok": not regressions,
        "threshold": threshold,
        "candidate_date": candidate.get("date"),
        "baseline_date": baseline.get("date"),
        "metrics": metrics,
        "missing": missing,
        "regressions": regressions,
    }


def render_markdown(report, candidate_path, baseline_path):
    lines = ["## Vault benchmark regression gate", ""]
    lines.append(f"- Threshold: more than {report['threshold'] * 100:.0f}% slower than baseline")
    lines.append(
        f"- Baseline: {report['baseline_date'] or '?'} ({baseline_path})"
    )
    lines.append(
        f"- Candidate: {report['candidate_date'] or '?'} ({candidate_path})"
    )
    lines.append("")
    lines.append("| metric | baseline s | candidate s | change | result |")
    lines.append("|---|---|---|---|---|")
    for entry in report["metrics"]:
        result = "REGRESSION" if entry["regression"] else "ok"
        lines.append(
            f"| {entry['metric']} | {entry['baseline_s']:.3f} | "
            f"{entry['candidate_s']:.3f} | {entry['change_pct']:+.1f}% | {result} |"
        )
    for note in report["missing"]:
        lines.append(f"- skipped: {note}")
    lines.append("")
    if report["regressions"]:
        lines.append(
            "**Regression:** "
            + ", ".join(
                f"{entry['metric']} {entry['change_pct']:+.1f}%"
                for entry in report["regressions"]
            )
            + " — follow the tracking issue opened by the bench workflow."
        )
    else:
        lines.append("All compared phases are within the threshold.")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", help="fresh bench_results.json")
    parser.add_argument("--baseline", help="explicit baseline JSON file")
    parser.add_argument(
        "--baseline-dir", default="bench/results", help="directory of dated baselines"
    )
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument("--json-out", help="write the report JSON here")
    parser.add_argument("--markdown-out", help="write the report markdown here")
    parser.add_argument("--fail", action="store_true", help="exit 1 on regression")
    args = parser.parse_args(argv)

    candidate = load_json(args.candidate)
    baseline_path = args.baseline or latest_baseline(
        args.baseline_dir, exclude=args.candidate
    )
    baseline = load_json(baseline_path)
    report = compare(candidate, baseline, args.threshold)
    report["candidate_path"] = args.candidate
    report["baseline_path"] = baseline_path
    markdown = render_markdown(report, args.candidate, baseline_path)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.markdown_out:
        with open(args.markdown_out, "w", encoding="utf-8") as f:
            f.write(markdown + "\n")
    print(markdown)
    if args.fail and not report["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
