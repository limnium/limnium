#!/usr/bin/env python3
"""Generate the public reproducible benchmark scorecard (#306).

Reads the committed vault benchmark results in `bench/results/` and emits:

* `bench/scorecard.json` — machine-readable scorecard derived only from
  committed result files (no numbers are invented; unmeasured metrics are
  explicitly `null` / `not_measured`);
* `bench/SCORECARD.md` — the human-readable scorecard/methodology page.

The newest `YYYY-MM-DD.json` is the baseline. Competitor metrics are
taken from the newest results file that measured restic/borg/kopia; when
that is not the baseline the scorecard states the different run, host,
and engine version. Same-run verdicts (`win` / `parity` / `gap`) are only
emitted when the compared rows come from the same results file.

Usage:
    python3 bench/scorecard.py                # write scorecard.json + SCORECARD.md
    python3 bench/scorecard.py --check        # fail if committed files are stale
    python3 bench/scorecard.py --self-test
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

SCHEMA_VERSION = 1
KIND = "limnium-benchmark-scorecard"
COMPETITORS = ["restic", "borg", "kopia"]
DATE_FILE_PREFIX = "20"

REFRESH_CHECKLIST = [
    "Run `cargo build --release -p limnium-cli` on a quiet machine (record load average).",
    "Install competitors (restic, borg, kopia) so the comparison rows are measured, not skipped.",
    "Run `python3 bench/vault-bench.py` and commit the emitted JSON as `bench/results/YYYY-MM-DD.json`.",
    "Run `python3 bench/scorecard.py` and commit the regenerated `bench/scorecard.json` + `bench/SCORECARD.md`.",
    "Run `python3 bench/scorecard.py --check` and `python3 bench/compare_results.py <new.json> --baseline-dir bench/results`.",
    "Update the Benchmarks page on limnium.github.io from the committed scorecard (owner-gated publish).",
    "Note any skipped tool or harness in the scorecard; never fabricate a missing number.",
]


def _load_results(directory: pathlib.Path) -> list[tuple[str, dict]]:
    files = sorted(
        path for path in directory.glob(f"{DATE_FILE_PREFIX}*.json") if path.is_file()
    )
    out = []
    for path in files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if doc.get("kind") == "limnium-vault-bench":
            out.append((path.name, doc))
    return out


def _rows(doc: dict, tool: str) -> list[dict]:
    return [
        row
        for row in doc.get("rows", [])
        if row.get("tool") == tool
        and row.get("measured")
        and not row.get("skipped")
    ]


def _row_metric(rows: list[dict], prefix: str, key: str, aggregate=sum):
    values = [row.get(key, 0) for row in rows if str(row.get("op", "")).startswith(prefix)]
    if not values:
        return None
    if aggregate is max:
        best = max(values)
        return best if best > 0 else None
    return aggregate(values)


def _metrics(doc: dict, tool: str) -> dict | None:
    rows = _rows(doc, tool)
    if not rows:
        return None
    incr = [row for row in rows if str(row.get("op", "")).startswith("backup (incr")]
    cold = next((row for row in rows if row.get("op") == "backup (cold)"), None)
    return {
        "cold_backup_wall_s": cold.get("wall_s") if cold else None,
        "cold_backup_cpu_s": cold.get("cpu_s") if cold else None,
        "cold_image_bytes": cold.get("total_bytes") if cold else None,
        "cold_peak_rss_bytes": cold.get("peak_rss_bytes") if cold else None,
        "incremental_rounds": len(incr),
        "incremental_wall_s": round(sum(r.get("wall_s", 0) for r in incr), 6) if incr else None,
        "incremental_cpu_s": round(sum(r.get("cpu_s", 0) for r in incr), 6) if incr else None,
        "incremental_uploaded_bytes": sum(r.get("uploaded_bytes", 0) for r in incr) if incr else None,
        "incremental_peak_rss_bytes": max((r.get("peak_rss_bytes", 0) for r in incr), default=0) or None,
        "verify_wall_s": _row_metric(rows, "verify", "wall_s"),
        "verify_cpu_s": _row_metric(rows, "verify", "cpu_s"),
        "prune_wall_s": _row_metric(rows, "prune", "wall_s"),
        "prune_cpu_s": _row_metric(rows, "prune", "cpu_s"),
        "restore_latest_wall_s": _row_metric(rows, "restore (latest)", "wall_s"),
        "restore_latest_cpu_s": _row_metric(rows, "restore (latest)", "cpu_s"),
        "restore_latest_peak_rss_bytes": _row_metric(rows, "restore (latest)", "peak_rss_bytes", max),
        "restore_path_wall_s": _row_metric(rows, "restore (path", "wall_s"),
    }


def _measured_tools(doc: dict) -> list[str]:
    tools = []
    for name in [*COMPETITORS, "limnium"]:
        if _rows(doc, name):
            tools.append(name)
    return tools


def _dedup(logical_bytes: int | None, metrics: dict | None) -> dict:
    if not logical_bytes or not metrics or not metrics.get("cold_image_bytes"):
        return {"status": "not_measured", "logical_bytes": logical_bytes}
    image = metrics["cold_image_bytes"]
    return {
        "logical_bytes": logical_bytes,
        "cold_image_bytes": image,
        "size_ratio": round(image / logical_bytes, 6),
        "reduction_percent": round((1 - image / logical_bytes) * 100, 3),
        "note": "Synthetic mixed corpus (compressible text + incompressible noise); "
        "ratio reflects dedup + compression (see benchmark-methodology.md).",
    }


def _encryption_overhead(doc: dict, plain: dict | None) -> dict:
    encrypted = _metrics(doc, "limnium[encrypted]")
    if encrypted is None or plain is None:
        return {
            "status": "not_measured",
            "note": "This baseline predates the `limnium[encrypted]` harness phase or could "
            "not run it; the next benchmark refresh records it (no number is fabricated).",
        }
    out = {"status": "measured", "encrypted": encrypted, "plain": plain}
    for key in ("cold_backup_wall_s", "cold_backup_cpu_s", "cold_image_bytes",
                "restore_latest_wall_s", "incremental_wall_s"):
        p = plain.get(key)
        e = encrypted.get(key)
        if p and e is not None:
            out[f"{key}_overhead_percent"] = round((e - p) / p * 100, 2)
    return out


def _profiles(doc: dict) -> dict:
    config = doc.get("config", {}).get("profile_compare", {})
    profiles = {}
    for name in config.get("profiles", []):
        metrics = _metrics(doc, f"limnium[{name}]")
        if metrics:
            profiles[name] = metrics
    return profiles


def _compare_same_run(doc: dict, filename: str) -> dict | None:
    measured = {tool: _metrics(doc, tool) for tool in ["limnium", *COMPETITORS]}
    measured = {tool: m for tool, m in measured.items() if m}
    if "limnium" not in measured or len(measured) < 2:
        return None
    verdicts = {}
    for metric in (
        "cold_backup_wall_s",
        "incremental_wall_s",
        "restore_latest_wall_s",
        "cold_image_bytes",
        "incremental_uploaded_bytes",
    ):
        values = {
            tool: m[metric]
            for tool, m in measured.items()
            if isinstance(m.get(metric), (int, float)) and m[metric] > 0
        }
        if "limnium" not in values or len(values) < 2:
            continue
        best = min(values.values())
        row = {}
        for tool, value in sorted(values.items()):
            if value <= best:
                verdict = "win"
            elif value <= best * 1.10:
                verdict = "parity"
            else:
                verdict = "gap"
            row[tool] = {"value": value, "verdict": verdict}
        verdicts[metric] = row
    if not verdicts:
        return None
    return {
        "source_file": filename,
        "date": doc.get("date"),
        "hardware": doc.get("hardware", {}),
        "tools": doc.get("tools", {}),
        "verdicts": verdicts,
        "note": "Verdicts compare rows from the same benchmark run only "
        "(win = best measured, parity = within 10%, gap = more than 10% behind).",
    }


def build_scorecard(results_dir: pathlib.Path) -> dict:
    results = _load_results(results_dir)
    if not results:
        raise SystemExit(f"error: no limnium-vault-bench results in {results_dir}")
    baseline_file, baseline = results[-1]
    logical = baseline.get("config", {}).get("logical_bytes")
    limnium_metrics = _metrics(baseline, "limnium")

    competitors_doc = None
    competitors_file = None
    for filename, doc in reversed(results):
        if any(_rows(doc, tool) for tool in COMPETITORS):
            competitors_doc = doc
            competitors_file = filename
            break
    competitor_tools = {}
    competitor_skipped = []
    if competitors_doc is not None:
        for tool in COMPETITORS:
            metrics = _metrics(competitors_doc, tool)
            if metrics:
                competitor_tools[tool] = metrics
        competitor_skipped = list(competitors_doc.get("skipped", []))

    same_run = _compare_same_run(baseline, baseline_file)
    same_run_doc = baseline
    same_run_file = baseline_file
    if same_run is None and competitors_doc is not None:
        same_run = _compare_same_run(competitors_doc, competitors_file)
        same_run_doc = competitors_doc
        same_run_file = competitors_file

    scorecard = {
        "kind": KIND,
        "version": SCHEMA_VERSION,
        "baseline": {
            "file": baseline_file,
            "date": baseline.get("date"),
            "generated_utc": baseline.get("generated_utc"),
            "hardware": baseline.get("hardware", {}),
            "tools": baseline.get("tools", {}),
            "engine_version": baseline.get("tools", {}).get("bench", {}).get("limnifs-engine"),
            "config": baseline.get("config", {}),
            "skipped": baseline.get("skipped", []),
        },
        "metrics": {
            "limnium": limnium_metrics,
            "dedup": _dedup(logical, limnium_metrics),
            "encryption_overhead": _encryption_overhead(baseline, limnium_metrics),
            "profiles": _profiles(baseline),
        },
        "competitors": {
            "status": "measured" if competitor_tools else "not_measured",
            "source_file": competitors_file,
            "different_run_from_baseline": competitors_file != baseline_file,
            "same_host_as_baseline": (
                competitors_doc is not None
                and competitors_doc.get("hardware") == baseline.get("hardware")
            )
            if competitors_doc is not None
            else None,
            "tools": competitor_tools,
            "skipped": competitor_skipped,
        },
        "same_run_comparison": same_run,
        "methodology": {
            "harness": "bench/vault-bench.py",
            "methodology_doc": "docs/trust/benchmark-methodology.md",
            "corpus": "deterministic synthetic corpus (compressible text + seeded noise)",
            "mutation_model": baseline.get("config", {}).get("mutation"),
            "summary": "Every tool runs the same deterministic corpus and mutation sequence on "
            "the same machine; wall time (monotonic), CPU-s (children rusage), per-child peak "
            "RSS (POSIX wait4, where reported), uploaded bytes (on-disk repository/vault delta) "
            "and repository/vault bytes are recorded. Absent tools are reported as skipped.",
        },
        "refresh": {
            "cadence": "quarterly, or after an engine/product release that changes "
            "backup/restore/compression behavior",
            "checklist": REFRESH_CHECKLIST,
        },
        "notes": baseline.get("notes", []),
    }
    # Keep the local variable intentionally referenced (same-run source is
    # part of the emitted same_run object above).
    _ = (same_run_doc, same_run_file)
    return scorecard


def _fmt_s(value) -> str:
    return f"{value:.2f}" if isinstance(value, (int, float)) else "—"


def _fmt_bytes(value) -> str:
    if not isinstance(value, (int, float)):
        return "—"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024.0 or unit == "TiB":
            return f"{size:,.2f} {unit}" if unit != "B" else f"{int(size):,} B"
        size /= 1024.0
    return "—"


def _fmt_int(value) -> str:
    return f"{int(value):,}" if isinstance(value, (int, float)) else "—"


def _fmt_pct(value) -> str:
    return f"{value:+.1f}%" if isinstance(value, (int, float)) else "—"


def render_markdown(scorecard: dict) -> str:
    baseline = scorecard["baseline"]
    metrics = scorecard["metrics"]
    lim = metrics["limnium"] or {}
    lines = [
        "# Limnium benchmark scorecard",
        "",
        "Reproducible public scorecard derived only from committed runs in "
        "`bench/results/`. Generated by `python3 bench/scorecard.py`; do not "
        "edit by hand. Unmeasured metrics are shown as `—`, never guessed.",
        "",
        f"- **Baseline:** `bench/results/{baseline['file']}` "
        f"({baseline.get('date')}, generated {baseline.get('generated_utc')})",
        f"- **Engine:** limnifs {baseline.get('engine_version') or 'unknown'}",
        f"- **Hardware:** {baseline.get('hardware', {}).get('cpu_model', 'unknown')} "
        f"({baseline.get('hardware', {}).get('cpu_count', '?')} CPU, "
        f"{_fmt_bytes(baseline.get('hardware', {}).get('memory_bytes'))} RAM, "
        f"{baseline.get('hardware', {}).get('platform', '?')})",
        f"- **Corpus:** {_fmt_bytes(baseline.get('config', {}).get('logical_bytes'))} logical, "
        f"{baseline.get('config', {}).get('incr_rounds')} incremental mutation rounds",
        f"- **Methodology:** [`docs/trust/benchmark-methodology.md`](../docs/trust/benchmark-methodology.md)",
        "",
        "## Headline metrics (Limnium)",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Cold backup wall / CPU-s | {_fmt_s(lim.get('cold_backup_wall_s'))} / {_fmt_s(lim.get('cold_backup_cpu_s'))} |",
        f"| Cold image bytes | {_fmt_int(lim.get('cold_image_bytes'))} ({_fmt_bytes(lim.get('cold_image_bytes'))}) |",
        f"| Incremental rounds (wall / CPU-s) | {lim.get('incremental_rounds', '—')} rounds · {_fmt_s(lim.get('incremental_wall_s'))} / {_fmt_s(lim.get('incremental_cpu_s'))} |",
        f"| Incremental update transfer | {_fmt_int(lim.get('incremental_uploaded_bytes'))} B ({_fmt_bytes(lim.get('incremental_uploaded_bytes'))}) |",
        f"| Verify (full) wall / CPU-s | {_fmt_s(lim.get('verify_wall_s'))} / {_fmt_s(lim.get('verify_cpu_s'))} |",
        f"| Prune wall / CPU-s | {_fmt_s(lim.get('prune_wall_s'))} / {_fmt_s(lim.get('prune_cpu_s'))} |",
        f"| Restore latest wall / CPU-s | {_fmt_s(lim.get('restore_latest_wall_s'))} / {_fmt_s(lim.get('restore_latest_cpu_s'))} |",
        f"| Restore single file wall | {_fmt_s(lim.get('restore_path_wall_s'))} |",
        f"| Peak RSS (cold backup / restore) | {_fmt_bytes(lim.get('cold_peak_rss_bytes'))} / {_fmt_bytes(lim.get('restore_latest_peak_rss_bytes'))} |",
        "",
        "## Deduplication / compression ratio",
        "",
    ]
    dedup = metrics["dedup"]
    if dedup.get("status") == "not_measured":
        lines.append("- not measured in this baseline")
    else:
        lines += [
            f"- Logical data: {_fmt_bytes(dedup['logical_bytes'])}",
            f"- Cold image: {_fmt_bytes(dedup['cold_image_bytes'])} "
            f"(ratio {dedup['size_ratio']:.3f}×, reduction {dedup['reduction_percent']:.2f}%)",
            f"- {dedup['note']}",
        ]
    lines += ["", "## Encryption overhead", ""]
    enc = metrics["encryption_overhead"]
    if enc.get("status") != "measured":
        lines.append(f"- not measured: {enc.get('note', '')}")
    else:
        lines += [
            "| Metric | Plain | Encrypted | Overhead |",
            "|---|---|---|---|",
            f"| Cold backup wall s | {_fmt_s(enc['plain'].get('cold_backup_wall_s'))} | {_fmt_s(enc['encrypted'].get('cold_backup_wall_s'))} | {_fmt_pct(enc.get('cold_backup_wall_s_overhead_percent'))} |",
            f"| Cold backup CPU s | {_fmt_s(enc['plain'].get('cold_backup_cpu_s'))} | {_fmt_s(enc['encrypted'].get('cold_backup_cpu_s'))} | {_fmt_pct(enc.get('cold_backup_cpu_s_overhead_percent'))} |",
            f"| Cold image bytes | {_fmt_int(enc['plain'].get('cold_image_bytes'))} | {_fmt_int(enc['encrypted'].get('cold_image_bytes'))} | {_fmt_pct(enc.get('cold_image_bytes_overhead_percent'))} |",
            f"| Incremental wall s | {_fmt_s(enc['plain'].get('incremental_wall_s'))} | {_fmt_s(enc['encrypted'].get('incremental_wall_s'))} | {_fmt_pct(enc.get('incremental_wall_s_overhead_percent'))} |",
            f"| Restore latest wall s | {_fmt_s(enc['plain'].get('restore_latest_wall_s'))} | {_fmt_s(enc['encrypted'].get('restore_latest_wall_s'))} | {_fmt_pct(enc.get('restore_latest_wall_s_overhead_percent'))} |",
        ]
    lines += ["", "## Tiering / compression profile comparison", ""]
    profiles = metrics["profiles"]
    if not profiles:
        lines.append("- no profile-comparison rows in the baseline")
    else:
        lines += [
            "| Profile | Cold backup wall / CPU-s | Cold image bytes | Incremental Δ bytes | Restore latest wall / CPU-s |",
            "|---|---|---|---|---|",
        ]
        for name in sorted(profiles):
            m = profiles[name]
            lines.append(
                f"| `{name}` | {_fmt_s(m.get('cold_backup_wall_s'))} / "
                f"{_fmt_s(m.get('cold_backup_cpu_s'))} | "
                f"{_fmt_int(m.get('cold_image_bytes'))} | "
                f"{_fmt_int(m.get('incremental_uploaded_bytes'))} | "
                f"{_fmt_s(m.get('restore_latest_wall_s'))} / "
                f"{_fmt_s(m.get('restore_latest_cpu_s'))} |"
            )
    lines += ["", "## Competitors (open-source incumbents)", ""]
    comp = scorecard["competitors"]
    if comp["status"] != "measured":
        lines.append("- not measured in any committed results file (skipped, never fabricated)")
    else:
        lines += [
            f"- **Source:** `bench/results/{comp['source_file']}`",
            f"- **Different run from baseline:** {'yes' if comp['different_run_from_baseline'] else 'no'} "
            f"(same host as baseline: {comp['same_host_as_baseline']})",
            "",
            "Competitor rows come from the source file above, which is a different run from "
            "the baseline unless `different_run_from_baseline` is false; compare same-run "
            "rows in the verdicts section instead of mixing runs.",
            "",
            "| Tool | Cold backup wall s | Cold image bytes | Incremental wall s | Incremental Δ bytes | Restore latest wall s | Peak RSS (cold) |",
            "|---|---|---|---|---|---|---|",
        ]
        for tool in sorted(comp["tools"]):
            m = comp["tools"][tool]
            lines.append(
                f"| `{tool}` | {_fmt_s(m.get('cold_backup_wall_s'))} | "
                f"{_fmt_int(m.get('cold_image_bytes'))} | {_fmt_s(m.get('incremental_wall_s'))} | "
                f"{_fmt_int(m.get('incremental_uploaded_bytes'))} | "
                f"{_fmt_s(m.get('restore_latest_wall_s'))} | "
                f"{_fmt_bytes(m.get('cold_peak_rss_bytes'))} |"
            )
        if comp.get("skipped"):
            lines += ["", "Skipped/failed entries reported by the harness:"]
            lines += [f"- {note}" for note in comp["skipped"]]
    same = scorecard.get("same_run_comparison")
    lines += ["", "## Same-run verdicts", ""]
    if not same:
        lines.append("- no committed run measured both Limnium and a competitor")
    else:
        lines += [
            f"Source: `bench/results/{same['source_file']}` (same run for all tools).",
            "",
            "| Metric | Tool | Value | Verdict |",
            "|---|---|---|---|",
        ]
        for metric in sorted(same["verdicts"]):
            for tool, entry in sorted(same["verdicts"][metric].items()):
                lines.append(
                    f"| {metric} | `{tool}` | {entry['value']} | **{entry['verdict']}** |"
                )
        lines += ["", f"- {same['note']}"]
    lines += [
        "",
        "## Not measured / caveats",
        "",
        "- The vault harness corpus is deterministic **synthetic** (compressible text + "
        "seeded noise), not a real-world corpus; engine-level real-corpus compression "
        "figures live in the `limnifs/limnifs` scorecard, not here.",
        "- Wall times are sensitive to host load; check the baseline's `notes` and host "
        "load, and prefer same-run comparisons for verdicts.",
        "- Peak RSS is recorded per child process where the platform reports it (POSIX "
        "`wait4`); older baseline files predate the field and show `—`.",
        "- Encryption overhead requires the `limnium[encrypted]` harness phase and is "
        "shown only when that phase ran in the baseline.",
        "- Fresh baselines are regenerated on the CI benchmark runner (`bench.yml`) and "
        "curated by hand; skipped tools are listed in the baseline `skipped` array.",
        "",
        "## Methodology and quarterly refresh checklist",
        "",
        "See [`docs/trust/benchmark-methodology.md`](../docs/trust/benchmark-methodology.md).",
        "",
    ]
    lines += [f"- [ ] {item}" for item in scorecard["refresh"]["checklist"]]
    lines += [
        "",
        "## Reproduce",
        "",
        "```sh",
        "cargo build --release -p limnium-cli",
        "python3 bench/vault-bench.py",
        "python3 bench/scorecard.py --check",
        "```",
        "",
    ]
    return "\n".join(lines)


def self_test() -> int:
    import tempfile

    doc = {
        "kind": "limnium-vault-bench",
        "date": "2026-01-02",
        "generated_utc": "2026-01-02T00:00:00Z",
        "config": {"logical_bytes": 1000, "incr_rounds": 1, "mutation": {}},
        "hardware": {"cpu_model": "test", "cpu_count": 1, "memory_bytes": 1},
        "tools": {"bench": {"limnifs-engine": "0.4.13"}},
        "rows": [
            {"tool": "limnium", "op": "backup (cold)", "wall_s": 1.0, "cpu_s": 0.5,
             "uploaded_bytes": 400, "total_bytes": 400, "peak_rss_bytes": 100,
             "measured": True, "skipped": False},
            {"tool": "limnium", "op": "backup (incr1)", "wall_s": 0.5, "cpu_s": 0.2,
             "uploaded_bytes": 100, "total_bytes": 500, "peak_rss_bytes": 90,
             "measured": True, "skipped": False},
            {"tool": "limnium", "op": "restore (latest)", "wall_s": 0.2, "cpu_s": 0.1,
             "uploaded_bytes": 0, "total_bytes": 500, "peak_rss_bytes": 80,
             "measured": True, "skipped": False},
            {"tool": "restic", "op": "backup (cold)", "wall_s": 2.0, "cpu_s": 1.0,
             "uploaded_bytes": 500, "total_bytes": 500, "measured": True, "skipped": False},
            {"tool": "restic", "op": "backup (incr1)", "wall_s": 1.0, "cpu_s": 0.5,
             "uploaded_bytes": 200, "total_bytes": 600, "measured": True, "skipped": False},
            {"tool": "restic", "op": "restore (latest)", "wall_s": 0.2, "cpu_s": 0.1,
             "uploaded_bytes": 0, "total_bytes": 600, "measured": True, "skipped": False},
        ],
        "skipped": ["borg: not installed — skipped"],
        "notes": [],
    }
    with tempfile.TemporaryDirectory() as tmp:
        directory = pathlib.Path(tmp)
        (directory / "2026-01-02.json").write_text(json.dumps(doc), encoding="utf-8")
        scorecard = build_scorecard(directory)
        lim = scorecard["metrics"]["limnium"]
        if lim["cold_backup_wall_s"] != 1.0 or lim["incremental_uploaded_bytes"] != 100:
            print(f"self-test: metrics wrong: {lim}", file=sys.stderr)
            return 1
        if scorecard["metrics"]["dedup"]["reduction_percent"] != 60.0:
            print("self-test: dedup ratio wrong", file=sys.stderr)
            return 1
        if scorecard["metrics"]["encryption_overhead"]["status"] != "not_measured":
            print("self-test: encryption overhead must be not_measured", file=sys.stderr)
            return 1
        verdicts = scorecard["same_run_comparison"]["verdicts"]
        if verdicts["cold_backup_wall_s"]["limnium"]["verdict"] != "win":
            print(f"self-test: verdict wrong: {verdicts}", file=sys.stderr)
            return 1
        if verdicts["restore_latest_wall_s"]["restic"]["verdict"] != "win" and \
                verdicts["restore_latest_wall_s"]["restic"]["verdict"] != "parity":
            print("self-test: parity/win classification wrong", file=sys.stderr)
            return 1
        markdown = render_markdown(scorecard)
        if "Limnium benchmark scorecard" not in markdown or "## Same-run verdicts" not in markdown:
            print("self-test: markdown render failed", file=sys.stderr)
            return 1
        # Deterministic: regenerating yields identical bytes.
        if json.dumps(build_scorecard(directory), sort_keys=True) != json.dumps(scorecard, sort_keys=True):
            print("self-test: scorecard not deterministic", file=sys.stderr)
            return 1
    print("bench/scorecard.py self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results-dir", type=pathlib.Path,
                        default=pathlib.Path("bench/results"))
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("bench/scorecard.json"))
    parser.add_argument("--markdown", type=pathlib.Path, default=pathlib.Path("bench/SCORECARD.md"))
    parser.add_argument("--check", action="store_true",
                        help="fail if committed scorecard files differ from generated output")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    scorecard = build_scorecard(args.results_dir)
    json_text = json.dumps(scorecard, indent=2, sort_keys=True) + "\n"
    markdown_text = render_markdown(scorecard)
    if args.check:
        errors = []
        for path, expected in ((args.out, json_text), (args.markdown, markdown_text)):
            if not path.is_file():
                errors.append(f"missing {path}")
            elif path.read_text(encoding="utf-8") != expected:
                errors.append(f"{path} is stale (run `python3 bench/scorecard.py`)")
        if errors:
            for error in errors:
                print(f"error: {error}", file=sys.stderr)
            return 1
        print("bench/scorecard.py --check: ok")
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json_text, encoding="utf-8")
    args.markdown.parent.mkdir(parents=True, exist_ok=True)
    args.markdown.write_text(markdown_text, encoding="utf-8")
    print(f"wrote {args.out} and {args.markdown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
