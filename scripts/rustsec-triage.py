#!/usr/bin/env python3
"""RustSec advisory triage helper (`scripts/rustsec-triage.py`).

Validates the `[advisories] ignore` list in `deny.toml` and turns a
`cargo deny --format json check advisories` (or `cargo audit --json`)
report into a deterministic triage summary.

Checks:
* every ignored advisory has a well-formed id and a non-empty reason;
* no duplicate ignores;
* every advisory found in the report is either ignored in `deny.toml`
  (with a reason) or reported as a new, unignored finding;
* ignores that do not appear in the report are reported as possibly
  stale (so the list can be re-derived instead of accumulating).

Exit status: 0 when the config is valid and no unignored advisories are
present; 1 otherwise (unless `--report-only` is passed).

Usage:
    scripts/rustsec-triage.py --deny-toml deny.toml
    scripts/rustsec-triage.py --deny-toml deny.toml --report advisories.json
    scripts/rustsec-triage.py --report advisories.json --report-only
    scripts/rustsec-triage.py --self-test
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

IGNORE_BLOCK_RE = re.compile(r"ignore\s*=\s*\[(.*?)\]", re.DOTALL)
OBJECT_RE = re.compile(r"\{(.*?)\}", re.DOTALL)
FIELD_RE = re.compile(r"(\w+)\s*=\s*\"((?:[^\"\\]|\\.)*)\"")
ADVISORY_ID_RE = re.compile(
    r"^(?:RUSTSEC-\d{4}-\d{3,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{4,})$"
)


def parse_ignores(deny_toml: pathlib.Path) -> tuple[list[dict], list[str]]:
    errors: list[str] = []
    ignores: list[dict] = []
    try:
        text = deny_toml.read_text(encoding="utf-8")
    except OSError as exc:
        return [], [f"cannot read {deny_toml}: {exc}"]
    match = IGNORE_BLOCK_RE.search(text)
    if not match:
        return [], []
    body = match.group(1)
    # Remove line comments outside strings (simple: strip from # to EOL).
    stripped_lines = []
    for line in body.splitlines():
        stripped_lines.append(re.sub(r"#.*$", "", line))
    body = "\n".join(stripped_lines)
    for index, obj in enumerate(OBJECT_RE.finditer(body)):
        fields = {key: value for key, value in FIELD_RE.findall(obj.group(1))}
        if not fields:
            errors.append(f"ignore entry {index + 1} is not an object with id/reason")
            continue
        advisory_id = fields.get("id", "").strip()
        reason = fields.get("reason", "").strip()
        if not advisory_id:
            errors.append(f"ignore entry {index + 1} has no id")
            continue
        if not ADVISORY_ID_RE.match(advisory_id):
            errors.append(f"ignore entry {index + 1} has malformed advisory id {advisory_id!r}")
        if not reason:
            errors.append(f"ignore {advisory_id} has no reason")
        elif reason.upper() in {"TODO", "TBD", "N/A"}:
            errors.append(f"ignore {advisory_id} has placeholder reason {reason!r}")
        ignores.append({"id": advisory_id, "reason": reason})
    # Catch plain-string entries in the ignore list.
    remaining = OBJECT_RE.sub("", body)
    for quoted in re.findall(r"\"([^\"]+)\"", remaining):
        errors.append(f"ignore {quoted!r} is missing a reason (use {{ id = ..., reason = ... }})")
    seen: set[str] = set()
    for entry in ignores:
        if entry["id"] in seen:
            errors.append(f"duplicate ignore for {entry['id']}")
        seen.add(entry["id"])
    return ignores, errors


def extract_findings(doc: object) -> list[dict]:
    """Extract advisory findings from cargo-deny or cargo-audit JSON."""
    findings: list[dict] = []
    seen: set[tuple] = set()

    def add(advisory_id: str, package: str | None, version: str | None) -> None:
        key = (advisory_id, package, version)
        if key not in seen and ADVISORY_ID_RE.match(advisory_id):
            seen.add(key)
            findings.append({"id": advisory_id, "package": package, "version": version})

    def walk(node: object, package: str | None = None, version: str | None = None) -> None:
        if isinstance(node, dict):
            new_package = package
            new_version = version
            pkg = node.get("package")
            if isinstance(pkg, dict):
                if isinstance(pkg.get("name"), str):
                    new_package = pkg["name"]
                if isinstance(pkg.get("version"), str):
                    new_version = pkg["version"]
            for key in ("name", "package_name"):
                if key in node and isinstance(node[key], str) and key == "package_name":
                    new_package = node[key]
            if "version" in node and isinstance(node["version"], str) and "advisory" in node:
                new_version = node["version"]
            advisory = node.get("advisory")
            if isinstance(advisory, dict) and isinstance(advisory.get("id"), str):
                add(advisory["id"], new_package, new_version)
            if isinstance(node.get("id"), str) and (
                "advisory" in node or "fields" in node or "package" in node
            ):
                add(node["id"], new_package, new_version)
            for value in node.values():
                walk(value, new_package, new_version)
        elif isinstance(node, list):
            for item in node:
                walk(item, package, version)

    walk(doc)
    findings.sort(key=lambda item: (item["id"], item["package"] or "", item["version"] or ""))
    return findings


def load_report(text: str) -> object:
    """Parse a JSON document or cargo-deny's JSON-lines event stream."""
    try:
        return json.loads(text)
    except ValueError:
        events = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
        return events


def run_cargo_deny() -> tuple[int, object | None, str]:
    command = [
        "cargo",
        "deny",
        "--format",
        "json",
        "check",
        "advisories",
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as exc:
        return 1, None, f"cannot run cargo-deny: {exc}"
    # cargo-deny emits its JSON event stream on stderr; some versions use stdout.
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    report = load_report(combined)
    return result.returncode, report, ""


def triage(ignores: list[dict], findings: list[dict]) -> dict:
    ignored_ids = {entry["id"]: entry["reason"] for entry in ignores}
    unignored = [f for f in findings if f["id"] not in ignored_ids]
    found_ids = {f["id"] for f in findings}
    stale = [entry["id"] for entry in ignores if findings and entry["id"] not in found_ids]
    return {
        "ignored": sorted(ignored_ids),
        "findings": findings,
        "unignored": unignored,
        "stale_ignores": stale,
    }


def render(result: dict) -> str:
    lines = ["# RustSec advisory triage", ""]
    lines.append(f"- Ignored in `deny.toml`: {len(result['ignored'])}")
    lines.append(f"- Findings in report: {len(result['findings'])}")
    lines.append(f"- Unignored findings: {len(result['unignored'])}")
    lines.append(f"- Possibly stale ignores: {len(result['stale_ignores'])}")
    if result["unignored"]:
        lines += ["", "## Unignored findings (action required)", ""]
        for item in result["unignored"]:
            package = item["package"] or "unknown package"
            version = f" {item['version']}" if item["version"] else ""
            lines.append(f"- `{item['id']}` — {package}{version}")
    if result["stale_ignores"]:
        lines += ["", "## Possibly stale ignores (re-derive, do not extend)", ""]
        for advisory_id in result["stale_ignores"]:
            lines.append(f"- `{advisory_id}`")
    lines.append("")
    return "\n".join(lines)


def self_test() -> int:
    import tempfile

    sample_toml = """
[advisories]
ignore = [
    { id = "RUSTSEC-2025-0052", reason = "async-std via gpui" },
    { id = "GHSA-xxxx-yyyy-zzzz", reason = "test entry" },
]
"""
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "deny.toml"
        path.write_text(sample_toml, encoding="utf-8")
        ignores, errors = parse_ignores(path)
        if errors or len(ignores) != 2:
            print(f"self-test: valid deny.toml rejected: {errors}", file=sys.stderr)
            return 1
        bad = pathlib.Path(tmp) / "bad.toml"
        bad.write_text('[advisories]\nignore = [\n  { id = "RUSTSEC-2025-0052" },\n  { id = "RUSTSEC-2025-0052", reason = "dup" },\n]\n', encoding="utf-8")
        _, errors = parse_ignores(bad)
        if len(errors) < 2:
            print(f"self-test: malformed deny.toml accepted: {errors}", file=sys.stderr)
            return 1

    report = {
        "advisories": {
            "found": [
                {
                    "advisory": {"id": "RUSTSEC-2025-0052"},
                    "package": {"name": "async-std", "version": "1.12.0"},
                },
                {
                    "advisory": {"id": "RUSTSEC-2099-0001"},
                    "package": {"name": "new-crate", "version": "0.1.0"},
                },
            ]
        }
    }
    findings = extract_findings(report)
    result = triage(ignores, findings)
    if [f["id"] for f in result["unignored"]] != ["RUSTSEC-2099-0001"]:
        print(f"self-test: unignored findings wrong: {result['unignored']}", file=sys.stderr)
        return 1
    if result["stale_ignores"] != ["GHSA-xxxx-yyyy-zzzz"]:
        print(f"self-test: stale ignores wrong: {result['stale_ignores']}", file=sys.stderr)
        return 1

    audit = {
        "vulnerabilities": {
            "list": [
                {
                    "advisory": {"id": "RUSTSEC-2099-0002"},
                    "package": {"name": "other", "version": "1.0.0"},
                }
            ]
        }
    }
    if [f["id"] for f in extract_findings(audit)] != ["RUSTSEC-2099-0002"]:
        print("self-test: cargo-audit report parse failed", file=sys.stderr)
        return 1

    json_lines = "\n".join(
        [
            json.dumps(
                {
                    "type": "diagnostic",
                    "fields": {
                        "advisory": {"id": "RUSTSEC-2099-0003"},
                        "package": {"name": "deny-crate", "version": "2.0.0"},
                    },
                }
            ),
            json.dumps({"type": "summary", "fields": {"advisories": {"errors": 1}}}),
        ]
    )
    parsed = load_report(json_lines)
    deny_findings = extract_findings(parsed)
    if [(f["id"], f["package"]) for f in deny_findings] != [("RUSTSEC-2099-0003", "deny-crate")]:
        print(f"self-test: cargo-deny JSON-lines parse failed: {deny_findings}", file=sys.stderr)
        return 1
    print("rustsec-triage.py self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--deny-toml", type=pathlib.Path, default=pathlib.Path("deny.toml"))
    parser.add_argument("--report", type=pathlib.Path, help="cargo deny/audit JSON advisory report")
    parser.add_argument(
        "--cargo-deny",
        action="store_true",
        help="run `cargo deny --format json check advisories` and triage its output",
    )
    parser.add_argument("--report-only", action="store_true", help="exit 0 even with unignored findings")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of Markdown")
    parser.add_argument("--self-test", action="store_true", help="run built-in checks and exit")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    ignores, errors = parse_ignores(args.deny_toml)
    findings: list[dict] = []
    if args.cargo_deny:
        deny_rc, report, deny_error = run_cargo_deny()
        if deny_error:
            print(f"error: {deny_error}", file=sys.stderr)
            return 1
        if report is not None:
            findings = extract_findings(report)
    if args.report:
        try:
            text = args.report.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot read advisory report {args.report}: {exc}", file=sys.stderr)
            return 1
        findings = extract_findings(load_report(text))
    result = triage(ignores, findings)

    if args.json:
        payload = {"errors": errors, **result}
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(render(result))
        if errors:
            print("## Configuration errors", file=sys.stderr)
            for error in errors:
                print(f"- {error}", file=sys.stderr)

    failed = bool(errors) or bool(result["unignored"])
    if failed and not args.report_only:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
