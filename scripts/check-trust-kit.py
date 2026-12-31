#!/usr/bin/env python3
"""Validate the trust/transparency/community kit (#306).

Checks that the committed kit is present, honest, and fresh:

* required trust, community, benchmark, and issue-template files exist;
* the whitepaper, case-study template, analyst briefing, press kit,
  design-partner runbook, and transparency template retain their honest
  status markers (audit not performed, no certifications, illustrative
  scenarios are NOT real customers, consent required, owner-gated);
* the committed scorecard (`bench/scorecard.json` / `SCORECARD.md`)
  matches the committed results (`bench/scorecard.py --check`);
* the committed whitepaper HTML matches its Markdown source
  (`scripts/build-whitepaper.py --check`).

Usage:
    python3 scripts/check-trust-kit.py
    python3 scripts/check-trust-kit.py --self-test
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

REQUIRED_FILES = [
    "docs/trust/README.md",
    "docs/trust/whitepaper.md",
    "docs/trust/whitepaper.html",
    "docs/trust/benchmark-methodology.md",
    "docs/trust/design-partner-program.md",
    "docs/trust/case-study-template.md",
    "docs/trust/analyst-briefing.md",
    "docs/trust/press-kit.md",
    "docs/trust/transparency-report-template.md",
    "docs/trust/community.md",
    "bench/scorecard.py",
    "bench/scorecard.json",
    "bench/SCORECARD.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
    ".github/ISSUE_TEMPLATE/good-first-issue.md",
    ".github/ISSUE_TEMPLATE/design-partner.md",
]


def normalize(text: str) -> str:
    return " ".join(text.split()).lower()


def check_text(root: pathlib.Path, rel: str, needles: list[str]) -> list[str]:
    path = root / rel
    if not path.is_file():
        return [f"missing {rel}"]
    text = normalize(path.read_text(encoding="utf-8"))
    return [
        f"{rel}: missing honesty marker {needle!r}"
        for needle in needles
        if needle.lower() not in text
    ]


def check_scorecard(root: pathlib.Path) -> list[str]:
    errors = []
    path = root / "bench/scorecard.json"
    if not path.is_file():
        return ["missing bench/scorecard.json"]
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"bench/scorecard.json is invalid: {exc}"]
    if doc.get("kind") != "limnium-benchmark-scorecard":
        errors.append("bench/scorecard.json: unexpected kind")
    baseline = doc.get("baseline", {}).get("file")
    if baseline and not (root / "bench/results" / baseline).is_file():
        errors.append(f"bench/scorecard.json: baseline file missing: {baseline}")
    metrics = doc.get("metrics", {})
    if "limnium" not in metrics or not metrics["limnium"]:
        errors.append("bench/scorecard.json: missing limnium metrics")
    enc = metrics.get("encryption_overhead", {}).get("status")
    if enc not in ("measured", "not_measured"):
        errors.append("bench/scorecard.json: encryption_overhead status must be measured/not_measured")
    comp = doc.get("competitors", {})
    if comp.get("status") not in ("measured", "not_measured"):
        errors.append("bench/scorecard.json: competitors status must be measured/not_measured")
    return errors


def run_script(root: pathlib.Path, script: str, *args: str) -> list[str]:
    path = root / script
    if not path.is_file():
        return [f"missing {script}"]
    result = subprocess.run(
        [sys.executable, str(path), *args],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        return [f"{script} {' '.join(args)} failed: {detail}"]
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()

    if args.self_test:
        errors = [
            *run_script(root, "scripts/build-whitepaper.py", "--self-test"),
            *run_script(root, "bench/scorecard.py", "--self-test"),
        ]
        if errors:
            for error in errors:
                print(f"FAIL: {error}", file=sys.stderr)
            return 1
        print("scripts/check-trust-kit.py self-test: ok")
        return 0

    errors: list[str] = []
    for rel in REQUIRED_FILES:
        if not (root / rel).is_file():
            errors.append(f"missing {rel}")

    errors += check_text(
        root,
        "docs/trust/whitepaper.md",
        [
            "has not been performed",
            "not been formally assessed",
            "no certification",
            "honest limitations",
        ],
    )
    errors += check_text(
        root,
        "docs/trust/whitepaper.html",
        ["no audit, certification, or customer is claimed"],
    )
    errors += check_text(
        root,
        "docs/trust/case-study-template.md",
        ["not real customers", "illustrative", "written consent", "must never be published"],
    )
    errors += check_text(
        root,
        "docs/trust/analyst-briefing.md",
        ["not yet performed", "none claimed", "owner-gated"],
    )
    errors += check_text(
        root,
        "docs/trust/design-partner-program.md",
        ["written consent", "never in invented customers", "owner"],
    )
    errors += check_text(
        root,
        "docs/trust/press-kit.md",
        ["owner-gated", "boilerplate", "no fabricated"],
    )
    errors += check_text(
        root,
        "docs/trust/transparency-report-template.md",
        ["template", "no telemetry", "never publish"],
    )
    errors += check_text(
        root,
        "docs/trust/benchmark-methodology.md",
        ["skipped, never fabricated", "quarterly refresh checklist", "synthetic"],
    )
    errors += check_text(
        root,
        "docs/trust/community.md",
        ["good-first-issue", "apache-2.0", "governance"],
    )
    errors += check_scorecard(root)
    errors += run_script(root, "scripts/build-whitepaper.py", "--self-test")
    errors += run_script(root, "scripts/build-whitepaper.py", "--check")
    errors += run_script(root, "bench/scorecard.py", "--self-test")
    errors += run_script(root, "bench/scorecard.py", "--check")

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(
        f"trust kit checks: ok ({len(REQUIRED_FILES)} files, scorecard + whitepaper fresh)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
