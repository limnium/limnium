#!/usr/bin/env python3
"""Unit tests for bench/compare_results.py (#304)."""

import json
import os
import tempfile
import unittest

import compare_results as gate


def result(
    date="2026-12-31",
    engine="0.4.13",
    hw=None,
    samples=None,
    rows=None,
    chunk_kb=None,
):
    hw = hw if hw is not None else {
        "platform": "macOS-14.1.1-arm64",
        "machine": "arm64",
        "cpu_model": "Apple M1 Max",
        "cpu_count": 10,
    }
    data = {
        "version": 2,
        "kind": "limnium-vault-bench",
        "date": date,
        "config": {
            "corpus_mb": 256,
            "incr_rounds": 5,
            "prune_keep": 3,
            "mutation": {"modify": 1},
            "chunk_kb": chunk_kb,
        },
        "hardware": hw,
        "tools": {"bench": {"limnifs-engine": engine}},
    }
    if samples is not None:
        data["phase_samples"] = samples
    if rows is not None:
        data["rows"] = rows
    return data


def rows_with(factor=1.0):
    return [
        {"tool": "limnium", "op": "backup (cold)", "wall_s": 1.0 * factor, "measured": True, "skipped": False},
        {"tool": "limnium", "op": "backup (incr1)", "wall_s": 0.2 * factor, "measured": True, "skipped": False},
        {"tool": "limnium", "op": "backup (incr2)", "wall_s": 0.2 * factor, "measured": True, "skipped": False},
        {"tool": "limnium", "op": "verify (full)", "wall_s": 0.2 * factor, "measured": True, "skipped": False},
        {"tool": "limnium", "op": "prune (keep 3)", "wall_s": 0.05 * factor, "measured": True, "skipped": False},
        {"tool": "limnium", "op": "restore (path, snapshot 1)", "wall_s": 0.02 * factor, "measured": True, "skipped": False},
        {"tool": "limnium", "op": "restore (latest)", "wall_s": 0.5 * factor, "measured": True, "skipped": False},
    ]


class CompareResultsTests(unittest.TestCase):
    def test_legacy_single_sample_regression_and_ok(self):
        base = result(rows=rows_with(1.0))
        cand_slow = result(rows=rows_with(1.5))
        report = gate.compare(cand_slow, base, 0.10)
        self.assertTrue(report["comparable"])
        self.assertFalse(report["ok"])
        names = [entry["metric"] for entry in report["regressions"]]
        self.assertIn("backup_incremental_total_s", names)

        cand_ok = result(rows=rows_with(1.03))
        report = gate.compare(cand_ok, base, 0.10)
        self.assertTrue(report["ok"])
        self.assertTrue(all(not entry["regression"] for entry in report["metrics"]))

    def test_config_mismatch_is_not_comparable(self):
        base = result(rows=rows_with(1.0))
        cand = result(rows=rows_with(1.5), chunk_kb=256)
        report = gate.compare(cand, base, 0.10)
        self.assertFalse(report["comparable"])
        self.assertTrue(report["ok"])
        self.assertTrue(any("config mismatch" in note for note in report["missing"]))

    def test_engine_mismatch_is_skipped_unless_forced(self):
        base = result(engine="0.3.68", rows=rows_with(1.0))
        cand = result(engine="0.4.13", rows=rows_with(1.5))
        report = gate.compare(cand, base, 0.10)
        self.assertFalse(report["comparable"])
        self.assertTrue(report["ok"])
        self.assertTrue(any("engine version differs" in note for note in report["missing"]))
        forced = gate.compare(cand, base, 0.10, ignore_engine=True)
        self.assertTrue(forced["comparable"])
        self.assertFalse(forced["ok"])

    def test_hardware_mismatch_is_skipped_unless_forced(self):
        base = result(
            hw={"platform": "macOS-26.7.3-arm64", "machine": "arm64"},
            rows=rows_with(1.0),
        )
        cand = result(
            hw={"platform": "macOS-14.1.1-arm64", "machine": "arm64",
                "cpu_model": "Apple M1 Max", "cpu_count": 10},
            rows=rows_with(1.5),
        )
        report = gate.compare(cand, base, 0.10)
        self.assertFalse(report["comparable"])
        forced = gate.compare(cand, base, 0.10, ignore_hardware=True)
        self.assertTrue(forced["comparable"])
        self.assertFalse(forced["ok"])

    def test_variance_aware_noise_band(self):
        names = [metric for metric, _ in gate.PHASE_METRICS]
        base_samples = {name: [1.0, 1.01, 0.99, 1.0, 1.02] for name in names}
        # Same median shift (+12%) but wide candidate spread: within noise.
        noisy = {
            "backup_cold_s": [1.13, 0.99, 1.15, 1.0, 1.14],
            **{name: [1.0, 1.01, 0.99, 1.0, 1.02] for name in names if name != "backup_cold_s"},
        }
        base = result(samples=base_samples)
        cand = result(samples=noisy)
        report = gate.compare(cand, base, 0.10)
        self.assertTrue(report["comparable"])
        entry = next(e for e in report["metrics"] if e["metric"] == "backup_cold_s")
        self.assertGreater(entry["change_pct"], 10.0)
        self.assertFalse(entry["regression"])
        self.assertEqual(entry["result"], "ok (noise)")
        self.assertGreater(entry["noise_floor_pct"], 5.0)

        # Tight, consistent +15% regression beyond the noise band.
        tight = {
            "backup_cold_s": [1.15, 1.16, 1.14, 1.15, 1.16],
            **{name: [1.0, 1.01, 0.99, 1.0, 1.02] for name in names if name != "backup_cold_s"},
        }
        report = gate.compare(result(samples=tight), base, 0.10)
        self.assertFalse(report["ok"])
        entry = next(e for e in report["metrics"] if e["metric"] == "backup_cold_s")
        self.assertTrue(entry["regression"])
        self.assertTrue(entry["beyond_noise"])

    def test_overlapping_noisy_shift_is_not_flagged(self):
        names = [metric for metric, _ in gate.PHASE_METRICS]
        base = result(samples={
            "backup_cold_s": [3.60, 3.86, 4.59],
            **{name: [1.0, 1.01, 0.99] for name in names if name != "backup_cold_s"},
        })
        # +13% median shift with delta > baseline IQR, but the candidate
        # distribution overlaps the slowest baseline round: host noise.
        cand = result(samples={
            "backup_cold_s": [3.88, 4.36, 4.67],
            **{name: [1.0, 1.01, 0.99] for name in names if name != "backup_cold_s"},
        })
        report = gate.compare(cand, base, 0.10)
        entry = next(e for e in report["metrics"] if e["metric"] == "backup_cold_s")
        self.assertGreater(entry["change_pct"], 10.0)
        self.assertFalse(entry["regression"])
        self.assertEqual(entry["result"], "ok (noise)")

    def test_baseline_selection_prefers_newest_comparable(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_ok = result(date="2026-12-30", samples={
                name: [1.0, 1.01, 0.99] for name, _ in gate.PHASE_METRICS
            })
            base_newer_other_engine = result(date="2026-12-31", engine="0.9.9", samples={
                name: [1.0, 1.0, 1.0] for name, _ in gate.PHASE_METRICS
            })
            for name, data in (("2026-12-30.json", base_ok), ("2026-12-31.json", base_newer_other_engine)):
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as handle:
                    json.dump(data, handle)
            cand = result(date="2027-01-01", samples={
                name: [1.01, 1.0, 1.0] for name, _ in gate.PHASE_METRICS
            })
            chosen = gate.select_baseline(cand, tmp)
            self.assertTrue(chosen.endswith("2026-12-30.json"), chosen)
            # With engine ignored, the newest file is comparable and chosen.
            chosen_ignored = gate.select_baseline(cand, tmp, ignore_engine=True)
            self.assertTrue(chosen_ignored.endswith("2026-12-31.json"), chosen_ignored)

    def test_markdown_reports_noise_and_skips(self):
        names = [metric for metric, _ in gate.PHASE_METRICS]
        base = result(samples={name: [1.0, 1.01, 0.99] for name in names})
        cand = result(samples={
            "backup_cold_s": [1.13, 0.99, 1.15, 1.0, 1.14],
            **{name: [1.0, 1.01, 0.99] for name in names if name != "backup_cold_s"},
        })
        report = gate.compare(cand, base, 0.10)
        text = gate.render_markdown(report, "candidate.json", "baseline.json")
        self.assertIn("ok (noise)", text)
        self.assertIn("noise (IQR)", text)
        skipped = gate.compare(
            result(rows=rows_with(1.5), chunk_kb=128),
            result(rows=rows_with(1.0)),
            0.10,
        )
        text = gate.render_markdown(skipped, "c.json", "b.json")
        self.assertIn("not comparable", text)
        self.assertIn("skipped:", text)


if __name__ == "__main__":
    unittest.main()
