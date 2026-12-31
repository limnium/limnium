#!/usr/bin/env python3
"""Repository assurance gates (CI + local).

Enforces the machine-checkable pieces of the security/assurance program
(issue #294):

* `.well-known/security.txt` exists and carries valid RFC 9116 fields
  (`Contact`, `Expires` in the future, `Canonical`, `Policy`, languages);
* `SECURITY.md` links the disclosure process, audit readiness pack,
  supply-chain docs, and advisory templates;
* the audit readiness pack exists, the report template is clearly marked
  `NOT YET PERFORMED`, and no document claims a completed audit;
* every GitHub Actions `uses:` reference is pinned to a 40-character
  commit SHA, every workflow declares `permissions:`, and no workflow
  uses `write-all` or `pull_request_target`;
* the SBOM generator/validator and RustSec triage helpers pass their
  built-in self-tests;
* a conservative secret scan over tracked files finds no private-key
  blocks or provider tokens (known test fixtures are allow-listed in
  `.github/secret-scan-allowlist.json` with a reason).

Usage:
    scripts/assurance-checks.py
    scripts/assurance-checks.py --root /path/to/repo
    scripts/assurance-checks.py --no-secret-scan
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import subprocess
import sys

SECURITY_TXT = pathlib.Path(".well-known/security.txt")
ADVISORY_URL = "https://github.com/limnium/limnium/security/advisories/new"
REQUIRED_SECURITY_DOCS = [
    "docs/security/threat-model.md",
    "docs/security/audit-readiness.md",
    "docs/security/audit-report-template.md",
    "docs/security/supply-chain.md",
    "docs/security/vulnerability-disclosure.md",
    "docs/security/advisory-template.md",
]
REQUIRED_SECURITY_LINKS = [
    "docs/security/audit-readiness.md",
    "docs/security/audit-report-template.md",
    "docs/security/supply-chain.md",
    "docs/security/vulnerability-disclosure.md",
    "docs/security/advisory-template.md",
    "docs/security/threat-model.md",
]
USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([^\s'\"#]+)", re.MULTILINE)
SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")
PLACEHOLDERS = ("example.com", "TODO", "TBD", "changeme", "<", ">", "placeholder")

SECRET_PATTERNS = [
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    ),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-live-key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("openai-style-key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]
PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
PEM_BODY_RE = re.compile(r"^[A-Za-z0-9+/]{32,}={0,2}$")
SKIP_PATH_PARTS = {"tests", "fixtures", "fuzz", "node_modules"}


def normalize(text: str) -> str:
    return " ".join(text.split())


def parse_security_txt(text: str) -> tuple[dict[str, list[str]], list[str]]:
    fields: dict[str, list[str]] = {}
    errors: list[str] = []
    last_key: str | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            last_key = None
            continue
        if line[0] in " \t" and last_key:
            fields[last_key][-1] += " " + line.strip()
            continue
        if ":" not in line:
            errors.append(f"security.txt:{number}: line is not a 'Field: value' entry")
            last_key = None
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            errors.append(f"security.txt:{number}: empty field name or value")
        fields.setdefault(key, []).append(value)
        last_key = key
    return fields, errors


def check_security_txt(root: pathlib.Path, now: dt.datetime) -> list[str]:
    path = root / SECURITY_TXT
    if not path.is_file():
        return [f"missing {SECURITY_TXT}"]
    fields, errors = parse_security_txt(path.read_text(encoding="utf-8"))
    contacts = fields.get("Contact", [])
    if not contacts:
        errors.append("security.txt: missing Contact")
    for contact in contacts:
        if not contact.startswith(("https://", "mailto:")):
            errors.append(f"security.txt: Contact must be https or mailto: {contact!r}")
    if ADVISORY_URL not in contacts:
        errors.append(f"security.txt: Contact must include {ADVISORY_URL}")
    for required in ("Canonical", "Policy", "Preferred-Languages"):
        values = fields.get(required, [])
        if len(values) != 1:
            errors.append(f"security.txt: {required} must appear exactly once")
    for field in ("Canonical", "Policy"):
        for value in fields.get(field, []):
            if not value.startswith("https://"):
                errors.append(f"security.txt: {field} must be an https URL: {value!r}")
    expires = fields.get("Expires", [])
    if len(expires) != 1:
        errors.append("security.txt: Expires must appear exactly once")
    else:
        try:
            moment = dt.datetime.fromisoformat(expires[0].replace("Z", "+00:00"))
            if moment.tzinfo is None:
                raise ValueError("timezone required")
            if moment <= now:
                errors.append(f"security.txt: Expires {expires[0]} is not in the future")
        except ValueError as exc:
            errors.append(f"security.txt: Expires is not RFC 3339: {expires[0]!r} ({exc})")
    for key, values in fields.items():
        for value in values:
            lowered = value.lower()
            if any(token in lowered for token in PLACEHOLDERS):
                errors.append(f"security.txt: {key} contains a placeholder: {value!r}")
    return errors


def check_security_md(root: pathlib.Path) -> list[str]:
    path = root / "SECURITY.md"
    if not path.is_file():
        return ["missing SECURITY.md"]
    text = normalize(path.read_text(encoding="utf-8"))
    errors = []
    for needle in [
        ADVISORY_URL,
        "Response targets",
        "Disclosure process",
        ".well-known/security.txt",
        *REQUIRED_SECURITY_LINKS,
    ]:
        if needle not in text:
            errors.append(f"SECURITY.md: missing reference {needle!r}")
    return errors


def check_docs(root: pathlib.Path) -> list[str]:
    errors = []
    for rel in REQUIRED_SECURITY_DOCS:
        if not (root / rel).is_file():
            errors.append(f"missing {rel}")
    readiness = root / "docs/security/audit-readiness.md"
    if readiness.is_file():
        text = normalize(readiness.read_text(encoding="utf-8")).lower()
        if "not been performed" not in text:
            errors.append("audit-readiness.md: must state the audit has not been performed")
        if "owner-gated" not in text:
            errors.append("audit-readiness.md: must flag owner-gated steps")
    template = root / "docs/security/audit-report-template.md"
    if template.is_file():
        text = normalize(template.read_text(encoding="utf-8"))
        if "NOT YET PERFORMED" not in text:
            errors.append("audit-report-template.md: must retain the NOT YET PERFORMED marker")
    supply = root / "docs/security/supply-chain.md"
    if supply.is_file():
        text = normalize(supply.read_text(encoding="utf-8")).lower()
        if "not been formally assessed" not in text:
            errors.append("supply-chain.md: must state the SLSA status honestly (not formally assessed)")
        if "slsa" not in text:
            errors.append("supply-chain.md: must document the SLSA target")
    return errors


def check_workflows(root: pathlib.Path) -> list[str]:
    errors = []
    workflow_dir = root / ".github/workflows"
    workflows = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
    if not workflows:
        return ["no workflow files found under .github/workflows"]
    for path in workflows:
        rel = path.relative_to(root)
        text = path.read_text(encoding="utf-8")
        for match in USES_RE.finditer(text):
            ref = match.group(1)
            if ref.startswith("./"):
                errors.append(f"{rel}: local action reference is not pinned: {ref}")
            elif not SHA_PIN_RE.match(ref):
                errors.append(f"{rel}: action is not pinned to a 40-hex commit SHA: {ref}")
        if not re.search(r"(?m)^permissions\s*:", text):
            errors.append(f"{rel}: missing top-level permissions:")
        if re.search(r"permissions\s*:\s*write-all", text):
            errors.append(f"{rel}: uses permissions: write-all")
        if re.search(r"(?m)^\s*pull_request_target\s*:", text):
            errors.append(f"{rel}: uses pull_request_target")
    return errors


def run_self_test(root: pathlib.Path, script: str) -> list[str]:
    path = root / "scripts" / script
    if not path.is_file():
        return [f"missing scripts/{script}"]
    result = subprocess.run(
        [sys.executable, str(path), "--self-test"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        return [f"scripts/{script} --self-test failed: {detail}"]
    return []


def load_allowlist(root: pathlib.Path) -> tuple[dict[str, set[str]], list[str]]:
    path = root / ".github/secret-scan-allowlist.json"
    errors: list[str] = []
    if not path.is_file():
        return {}, []
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, [f"cannot read secret-scan allowlist: {exc}"]
    if not isinstance(entries, list):
        return {}, ["secret-scan allowlist must be a JSON list"]
    allow: dict[str, set[str]] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"secret-scan allowlist entry {index} must be an object")
            continue
        rel = entry.get("path")
        literal = entry.get("literal")
        reason = entry.get("reason")
        if not isinstance(rel, str) or not rel:
            errors.append(f"secret-scan allowlist entry {index} has no path")
            continue
        if not isinstance(literal, str) or not literal:
            errors.append(f"secret-scan allowlist entry {index} has no literal")
            continue
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"secret-scan allowlist entry {index} has no reason")
            continue
        allow.setdefault(rel, set()).add(literal)
    return allow, errors


def tracked_files(root: pathlib.Path) -> list[str]:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if result.returncode == 0 and result.stdout:
            return sorted(x for x in result.stdout.decode("utf-8", "replace").split("\0") if x)
    except OSError:
        pass
    files = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and ".git" not in path.parts and "target" not in path.parts:
            files.append(str(path.relative_to(root)))
    return files


def scan_secrets(root: pathlib.Path) -> tuple[list[str], int]:
    allow, allow_errors = load_allowlist(root)
    findings: list[str] = list(allow_errors)
    scanned = 0
    for rel in tracked_files(root):
        parts = pathlib.PurePosixPath(rel).parts
        if any(part in SKIP_PATH_PARTS for part in parts):
            continue
        if rel in {"Cargo.lock", ".github/secret-scan-allowlist.json"}:
            # The allowlist quotes the known fake literals it excuses.
            continue
        path = root / rel
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096] or len(raw) > 4 * 1024 * 1024:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        allowed_literals = allow.get(rel, set())
        lines = text.splitlines()
        for number, line in enumerate(lines, start=1):
            if any(literal in line for literal in allowed_literals):
                continue
            for name, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(f"{rel}:{number}: {name}")
            for header in PEM_HEADER_RE.finditer(line):
                body_check = lines[number : number + 4]
                has_body = any(
                    PEM_BODY_RE.match(candidate.strip())
                    for candidate in body_check
                    if candidate.strip() and not candidate.startswith("-----")
                )
                if has_body:
                    findings.append(f"{rel}:{number}: private-key-block ({header.group(0)[:24]}...)")
                    break
    findings = sorted(set(findings))
    return findings, scanned


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of scripts/)",
    )
    parser.add_argument("--no-secret-scan", action="store_true", help="skip the secret scan")
    args = parser.parse_args()
    root = args.root.resolve()

    checks = [
        ("security.txt", lambda: check_security_txt(root, dt.datetime.now(dt.timezone.utc))),
        ("SECURITY.md", lambda: check_security_md(root)),
        ("audit readiness pack", lambda: check_docs(root)),
        ("workflow hardening", lambda: check_workflows(root)),
        (
            "script self-tests",
            lambda: [
                *run_self_test(root, "validate-sbom.py"),
                *run_self_test(root, "sbom.py"),
                *run_self_test(root, "rustsec-triage.py"),
                *run_self_test(root, "reproducibility-report.py"),
            ],
        ),
    ]
    failures = 0
    for label, check in checks:
        errors = check()
        if errors:
            failures += len(errors)
            print(f"FAIL: {label}", file=sys.stderr)
            for error in errors:
                print(f"  - {error}", file=sys.stderr)
        else:
            print(f"ok: {label}")

    if not args.no_secret_scan:
        findings, scanned = scan_secrets(root)
        if findings:
            failures += len(findings)
            print("FAIL: secret scan", file=sys.stderr)
            for finding in findings:
                print(f"  - {finding}", file=sys.stderr)
        else:
            print(f"ok: secret scan ({scanned} files)")

    if failures:
        print(f"assurance checks failed: {failures} problem(s)", file=sys.stderr)
        return 1
    print("assurance checks: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
