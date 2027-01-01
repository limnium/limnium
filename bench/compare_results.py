#!/usr/bin/env python3
"""Vault benchmark regression gate with variance-aware comparison (#199, #304).

Compares a fresh `vault-bench.py` JSON result against a committed baseline
in `bench/results/` and reports any Limnium phase whose wall time
regressed beyond the threshold *and* beyond measurement noise.

Comparability rules:

* config: corpus size, incremental rounds, mutation model, prune keep,
  chunk size / profile overrides must match;
* engine: the limnifs engine version (from `config.engine_version` or
  `tools.bench.limnifs-engine`) must match — a different engine chunker or
  codec profile is a different workload, not a regression (this is the
  triage outcome of #243: the 0.3.68 baseline used 256 KiB chunks while the
  `balanced` profile uses 64 KiB chunks, so the 12-16 baseline is not a
  valid baseline for 0.4.x). Use `--ignore-engine` to force a comparison;
* hardware: CPU model/count and platform must match when both sides record
  them (old schemas without `cpu_model` compare by platform string). Use
  `--ignore-hardware` to force a comparison.

Noise handling: when `phase_samples` is present (multi-round runs), the
gate uses the median as the point estimate and the interquartile range
(IQR = q3 - q1) as the noise band. A regression is flagged only when the
median change exceeds `--threshold`, the median delta exceeds the larger
of the baseline/candidate IQRs, **and** the candidate median exceeds the
slowest baseline round (non-overlapping distributions — wall-time jitter
that overlaps the baseline's observed range is reported as `ok (noise)`).
Single-sample legacy results (no `phase_samples`) fall back to the
original deterministic threshold rule.

When `--baseline-dir` is used without `--baseline`, the newest
*comparable* baseline is selected (newest matching config/engine/hardware);
if none is comparable the newest baseline is reported as skipped.

Usage:
  python3 bench/compare_results.py CANDIDATE.json \\
      [--baseline BASELINE.json | --baseline-dir bench/results] \\
      [--threshold 0.10] [--ignore-engine] [--ignore-hardware] \\
      [--json-out out.json] [--markdown-out out.md] [--fail]

Exit code: 0 when no regression (or not comparable / missing metrics),
1 with `--fail` when a regression is found.
"""

import argparse
import glob
import json
import math
import os
import statistics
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


def _float_list(values):
    out = []
    for value in values or []:
        try:
            out.append(float(value))
        except (TypeError, ValueError):
            continue
    return sorted(out)


def quantile(sorted_values, fraction):
    """Linear-interpolation quantile over sorted values (deterministic)."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    position = fraction * (len(sorted_values) - 1)
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return sorted_values[lower]
    weight = position - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def stats_from_samples(samples):
    samples = sorted(samples)
    if not samples:
        return None
    median = statistics.median(samples)
    q1 = quantile(samples, 0.25)
    q3 = quantile(samples, 0.75)
    trimmed = samples
    if len(samples) >= 5:
        drop = max(1, len(samples) // 10)
        trimmed = samples[drop : len(samples) - drop]
    mean = sum(samples) / len(samples)
    stdev = statistics.stdev(samples) if len(samples) > 1 else 0.0
    return {
        "median_s": round(median, 6),
        "min_s": round(samples[0], 6),
        "max_s": round(samples[-1], 6),
        "q1_s": round(q1, 6),
        "q3_s": round(q3, 6),
        "iqr_s": round(q3 - q1, 6),
        "mean_s": round(mean, 6),
        "trimmed_mean_s": round(sum(trimmed) / len(trimmed), 6),
        "stdev_s": round(stdev, 6),
        "rounds": len(samples),
        "samples_s": [round(value, 6) for value in samples],
    }


def metric_samples(result, metric):
    """Return per-round samples for a metric, or a single derived value."""
    samples_map = result.get("phase_samples") or {}
    if metric in samples_map:
        samples = _float_list(samples_map[metric])
        if samples:
            return samples
    stats_map = result.get("phase_stats") or {}
    if metric in stats_map and isinstance(stats_map[metric], dict):
        samples = _float_list(stats_map[metric].get("samples_s"))
        if samples:
            return samples
        median = stats_map[metric].get("median_s")
        if median is not None:
            return [float(median)]
    totals = phase_totals(result)
    value, count = totals.get(metric, (0.0, 0))
    if count == 0:
        return []
    return [value]


def engine_version(result):
    cfg = result.get("config") or {}
    engine = cfg.get("engine_version")
    if engine:
        return str(engine)
    tools = result.get("tools") or {}
    bench = tools.get("bench") if isinstance(tools, dict) else None
    if isinstance(bench, dict):
        engine = bench.get("limnifs-engine")
        if engine:
            return str(engine)
    return None


def config_key(result):
    cfg = result.get("config") or {}
    return (
        cfg.get("corpus_mb"),
        cfg.get("incr_rounds"),
        cfg.get("prune_keep"),
        json.dumps(cfg.get("mutation"), sort_keys=True),
        cfg.get("chunk_kb"),
        cfg.get("profile"),
    )


def hardware_key(result):
    hw = result.get("hardware") or {}
    platform = hw.get("platform")
    machine = hw.get("machine")
    cpu_model = hw.get("cpu_model")
    cpu_count = hw.get("cpu_count")
    if cpu_model:
        return ("cpu", platform, machine, cpu_model, cpu_count)
    if platform:
        return ("platform", platform, machine)
    return None


def hardware_comparable(candidate, baseline):
    cand = hardware_key(candidate)
    base = hardware_key(baseline)
    if cand is None or base is None:
        return True
    if cand[0] == "cpu" and base[0] == "cpu":
        return cand[1:] == base[1:]
    # One side lacks CPU details (older schema): require the same platform.
    return cand[1] == base[1]


def comparability(candidate, baseline, ignore_engine=False, ignore_hardware=False):
    """List of reasons why `baseline` is not comparable to `candidate`."""
    reasons = []
    if config_key(candidate) != config_key(baseline):
        reasons.append(
            "config mismatch (corpus_mb/incr_rounds/prune_keep/mutation/chunk_kb/profile differ); not comparable"
        )
    cand_engine = engine_version(candidate)
    base_engine = engine_version(baseline)
    if not ignore_engine and cand_engine and base_engine and cand_engine != base_engine:
        reasons.append(
            f"engine version differs (baseline {base_engine}, candidate {cand_engine}); "
            "re-baseline on the current engine (chunker/profile changes alter the workload)"
        )
    if not ignore_hardware and not hardware_comparable(candidate, baseline):
        reasons.append(
            f"hardware differs (baseline {hardware_key(baseline)}, candidate {hardware_key(candidate)}); "
            "commit a baseline measured on this hardware or pass --ignore-hardware"
        )
    return reasons


def metric_entry(metric, base_samples, cand_samples, threshold):
    base = stats_from_samples(base_samples)
    cand = stats_from_samples(cand_samples)
    if base is None:
        return None, f"{metric}: baseline has no measured row"
    if cand is None:
        return None, f"{metric}: candidate has no measured row"
    base_median = base["median_s"]
    cand_median = cand["median_s"]
    if base_median <= 0:
        return None, f"{metric}: baseline median is not positive"
    change = (cand_median - base_median) / base_median
    dispersion = max(base["iqr_s"], cand["iqr_s"])
    delta = cand_median - base_median
    both_multi = len(base_samples) >= 2 and len(cand_samples) >= 2
    multi_round = len(base_samples) > 1 or len(cand_samples) > 1
    if both_multi:
        # The candidate's central value must exceed the slowest baseline
        # round (non-overlapping distributions) AND the delta must exceed
        # the IQR noise band: a shift explained by load jitter that
        # overlaps the baseline's observed range is not a regression.
        beyond_noise = delta > dispersion and cand_median > base["max_s"]
    elif multi_round:
        beyond_noise = delta > dispersion
    else:
        beyond_noise = True
    exceeds_threshold = change > threshold
    regression = exceeds_threshold and beyond_noise
    if regression:
        result = "REGRESSION"
    elif exceeds_threshold:
        result = "ok (noise)"
    else:
        result = "ok"
    noise_pct = (dispersion / base_median * 100.0) if base_median > 0 else 0.0
    entry = {
        "metric": metric,
        "baseline_s": base_median,
        "candidate_s": cand_median,
        "baseline_median_s": base_median,
        "candidate_median_s": cand_median,
        "baseline_min_s": base["min_s"],
        "baseline_max_s": base["max_s"],
        "baseline_q1_s": base["q1_s"],
        "baseline_q3_s": base["q3_s"],
        "baseline_iqr_s": base["iqr_s"],
        "baseline_rounds": base["rounds"],
        "candidate_min_s": cand["min_s"],
        "candidate_max_s": cand["max_s"],
        "candidate_q1_s": cand["q1_s"],
        "candidate_q3_s": cand["q3_s"],
        "candidate_iqr_s": cand["iqr_s"],
        "candidate_rounds": cand["rounds"],
        "change_pct": round(change * 100.0, 2),
        "noise_floor_pct": round(noise_pct, 2),
        "delta_s": round(delta, 6),
        "dispersion_s": round(dispersion, 6),
        "beyond_noise": beyond_noise,
        "regression": regression,
        "result": result,
    }
    return entry, None


def compare(candidate, baseline, threshold, ignore_engine=False, ignore_hardware=False):
    reasons = comparability(candidate, baseline, ignore_engine, ignore_hardware)
    if reasons:
        return {
            "ok": True,
            "threshold": threshold,
            "comparable": False,
            "candidate_date": candidate.get("date"),
            "baseline_date": baseline.get("date"),
            "candidate_engine": engine_version(candidate),
            "baseline_engine": engine_version(baseline),
            "metrics": [],
            "missing": reasons,
            "regressions": [],
        }
    metrics = []
    missing = []
    regressions = []
    for metric, _ in PHASE_METRICS:
        base_samples = metric_samples(baseline, metric)
        cand_samples = metric_samples(candidate, metric)
        entry, note = metric_entry(metric, base_samples, cand_samples, threshold)
        if note:
            missing.append(note)
            continue
        metrics.append(entry)
        if entry["regression"]:
            regressions.append(entry)
    return {
        "ok": not regressions,
        "threshold": threshold,
        "comparable": True,
        "candidate_date": candidate.get("date"),
        "baseline_date": baseline.get("date"),
        "candidate_engine": engine_version(candidate),
        "baseline_engine": engine_version(baseline),
        "metrics": metrics,
        "missing": missing,
        "regressions": regressions,
    }


def _fmt_range(stats):
    if stats["rounds"] <= 1:
        return f"{stats['median_s']:.3f}"
    return f"{stats['median_s']:.3f} [{stats['min_s']:.3f}–{stats['max_s']:.3f}]"


def render_markdown(report, candidate_path, baseline_path):
    lines = ["## Vault benchmark regression gate", ""]
    lines.append(
        f"- Threshold: more than {report['threshold'] * 100:.0f}% slower than baseline "
        "and beyond the noise band (IQR)"
    )
    lines.append(f"- Baseline: {report['baseline_date'] or '?'} ({baseline_path})")
    lines.append(f"- Candidate: {report['candidate_date'] or '?'} ({candidate_path})")
    if report.get("candidate_engine") or report.get("baseline_engine"):
        lines.append(
            f"- Engine: candidate {report.get('candidate_engine') or '?'} · "
            f"baseline {report.get('baseline_engine') or '?'}"
        )
    lines.append("")
    if not report.get("comparable", True):
        for note in report["missing"]:
            lines.append(f"- skipped: {note}")
        lines.append("")
        lines.append("Baseline is not comparable; no regression decision was made.")
        lines.append("")
        return "\n".join(lines)
    lines.append(
        "| metric | baseline median (min–max) | candidate median (min–max) | change | noise (IQR) | result |"
    )
    lines.append("|---|---|---|---|---|---|")
    for entry in report["metrics"]:
        base_stats = {
            "median_s": entry["baseline_median_s"],
            "min_s": entry["baseline_min_s"],
            "max_s": entry["baseline_max_s"],
            "rounds": entry["baseline_rounds"],
        }
        cand_stats = {
            "median_s": entry["candidate_median_s"],
            "min_s": entry["candidate_min_s"],
            "max_s": entry["candidate_max_s"],
            "rounds": entry["candidate_rounds"],
        }
        lines.append(
            f"| {entry['metric']} | {_fmt_range(base_stats)} s | "
            f"{_fmt_range(cand_stats)} s | "
            f"{entry['change_pct']:+.1f}% | ±{entry['noise_floor_pct']:.1f}% | {entry['result']} |"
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
        lines.append("All compared phases are within the threshold and noise bounds.")
    lines.append("")
    return "\n".join(lines)


def select_baseline(candidate, directory, exclude=None, ignore_engine=False, ignore_hardware=False):
    """Pick the newest comparable baseline; fall back to the newest file."""
    exclude_real = os.path.realpath(exclude) if exclude else None
    paths = [
        path
        for path in sorted(glob.glob(os.path.join(directory, "*.json")))
        if os.path.realpath(path) != exclude_real
    ]
    if not paths:
        raise SystemExit(f"no baseline JSON found in {directory}")
    for path in reversed(paths):
        try:
            data = load_json(path)
        except (OSError, json.JSONDecodeError):
            continue
        if not comparability(candidate, data, ignore_engine, ignore_hardware):
            return path
    return paths[-1]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", help="fresh bench_results.json")
    parser.add_argument("--baseline", help="explicit baseline JSON file")
    parser.add_argument(
        "--baseline-dir", default="bench/results", help="directory of dated baselines"
    )
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument(
        "--ignore-engine",
        action="store_true",
        help="compare even when the engine version differs (triage only)",
    )
    parser.add_argument(
        "--ignore-hardware",
        action="store_true",
        help="compare even when the hardware signature differs",
    )
    parser.add_argument("--json-out", help="write the report JSON here")
    parser.add_argument("--markdown-out", help="write the report markdown here")
    parser.add_argument("--fail", action="store_true", help="exit 1 on regression")
    args = parser.parse_args(argv)

    candidate = load_json(args.candidate)
    if args.baseline:
        baseline_path = args.baseline
    else:
        baseline_path = select_baseline(
            candidate,
            args.baseline_dir,
            exclude=args.candidate,
            ignore_engine=args.ignore_engine,
            ignore_hardware=args.ignore_hardware,
        )
    baseline = load_json(baseline_path)
    report = compare(
        candidate,
        baseline,
        args.threshold,
        ignore_engine=args.ignore_engine,
        ignore_hardware=args.ignore_hardware,
    )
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
