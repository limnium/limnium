#!/usr/bin/env bash
# scripts/i18n-status.sh
#
# Translation coverage and catalog validation report for the Limnium
# locale catalogs (`locales/<tag>.json`).
#
# Checks every catalog is valid JSON, declares the matching locale tag,
# and has the same key set and `{placeholder}` names as English.
# Untranslated entries (values identical to English, e.g. proper names)
# are reported separately from missing entries; missing/empty entries
# fall back to English at runtime.
#
# Usage:
#   scripts/i18n-status.sh [--strict] [--verbose]
#
#   --strict   exit 1 on any validation error (missing/extra keys,
#              placeholder mismatch, empty value, malformed catalog)
#   --verbose  list missing and untranslated keys per locale
#
# Exit status: 0 on a clean report, 1 with --strict on errors, 2 on
# usage errors.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOCALES_DIR="${REPO_ROOT}/locales"

STRICT=0
VERBOSE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --strict) STRICT=1; shift ;;
        --verbose) VERBOSE=1; shift ;;
        -h|--help)
            awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
            exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [[ ! -d "${LOCALES_DIR}" ]]; then
    echo "FAIL: locales directory not found: ${LOCALES_DIR}" >&2
    exit 1
fi

python3 - "${LOCALES_DIR}" "${STRICT}" "${VERBOSE}" <<'PY'
import json
import os
import re
import sys

locales_dir, strict, verbose = sys.argv[1], sys.argv[2] == "1", sys.argv[3] == "1"
# Display order and canonical tags mirror Locale::ALL in limnium-cli/src/i18n.rs.
LOCALES = [
    ("en", "English"),
    ("de", "Deutsch"),
    ("es", "Español"),
    ("fr", "Français"),
    ("it", "Italiano"),
    ("ja", "日本語"),
    ("ko", "한국어"),
    ("pt", "Português"),
    ("ru", "Русский"),
    ("zh-Hans", "简体中文"),
    ("zh-Hant", "繁體中文"),
]

errors = 0


def error(message):
    global errors
    errors += 1
    print(f"ERROR: {message}")


def placeholders(template):
    names = set()
    i = 0
    chars = list(template)
    while i < len(chars):
        if chars[i] == "{":
            if i + 1 < len(chars) and chars[i + 1] == "{":
                i += 2
                continue
            try:
                end = chars.index("}", i + 1)
            except ValueError:
                i += 1
                continue
            name = "".join(chars[i + 1 : end])
            if name and re.fullmatch(r"[A-Za-z0-9_]+", name):
                names.add(name)
                i = end + 1
                continue
        i += 1
    return names


catalogs = {}
for code, _ in LOCALES:
    path = os.path.join(locales_dir, f"{code}.json")
    if not os.path.isfile(path):
        error(f"missing catalog {code}.json")
        continue
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        error(f"{code}.json is not valid JSON: {exc}")
        continue
    if not isinstance(data, dict) or not isinstance(data.get("strings"), dict):
        error(f"{code}.json must be an object with a 'strings' object")
        continue
    if data.get("locale") != code:
        error(f"{code}.json declares locale {data.get('locale')!r}, expected {code!r}")
    strings = {}
    ok = True
    for key, value in data["strings"].items():
        if not isinstance(key, str) or not isinstance(value, str):
            error(f"{code}.json has a non-string key/value pair")
            ok = False
            continue
        if not value:
            error(f"{code}.json has an empty translation for {key}")
            ok = False
            continue
        strings[key] = value
    if ok:
        catalogs[code] = strings

expected_files = {f"{code}.json" for code, _ in LOCALES}
if os.path.isdir(locales_dir):
    for name in sorted(os.listdir(locales_dir)):
        if name.endswith(".json") and name not in expected_files:
            error(f"unexpected catalog file {name} (not in Locale::ALL)")

english = catalogs.get("en", {})
if not english:
    error("English catalog is missing or empty")

print("Limnium i18n status")
print()
header = f"{'Locale':<10} {'Tag':<8} {'Translated':>12} {'Identical':>10} {'Missing':>8} {'Extra':>6} {'Coverage':>9}"
print(header)
print("-" * len(header))

for code, native in LOCALES:
    strings = catalogs.get(code)
    if strings is None:
        print(f"{native:<10} {code:<8} {'-':>12} {'-':>10} {'-':>8} {'-':>6} {'MISSING':>9}")
        continue
    missing = sorted(key for key in english if key not in strings)
    extra = sorted(key for key in strings if key not in english)
    identical = sorted(
        key
        for key in english
        if code != "en" and key in strings and strings[key] == english[key]
    )
    translated = 0 if code == "en" else sum(
        1 for key in english if key in strings and strings[key] != english[key]
    )
    total = len(english)
    if code == "en":
        translated = total
    coverage = 100 if total == 0 else translated * 100 // total
    print(
        f"{native:<10} {code:<8} {translated:>5}/{total:<6} {len(identical):>10} "
        f"{len(missing):>8} {len(extra):>6} {coverage:>8}%"
    )
    for key in missing:
        error(f"{code}: missing key {key}")
    for key in extra:
        error(f"{code}: extra key {key}")
    for key in sorted(english):
        if key not in strings:
            continue
        en_placeholders = placeholders(english[key])
        tr_placeholders = placeholders(strings[key])
        if en_placeholders != tr_placeholders:
            error(
                f"{code}: placeholder mismatch for {key}: "
                f"expected {sorted(en_placeholders)}, got {sorted(tr_placeholders)}"
            )
    if verbose:
        if missing:
            print(f"    missing: {', '.join(missing)}")
        if identical:
            print(f"    untranslated (identical to English): {', '.join(identical)}")

print()
if errors:
    print(f"i18n status: FAIL ({errors} issue(s))")
else:
    print("i18n status: OK (all catalogs valid and in sync with English)")

if strict and errors:
    sys.exit(1)
PY
