#!/usr/bin/env bash
# scripts/format-fixture.sh
#
# Capture a vault format-compatibility fixture (#217): build the CLI from
# the current tree (or use --bin-dir), create a deterministic tiny source
# tree, `limnium init` + `limnium backup` it into a fresh vault, and copy
# the resulting vault plus the exact source tree into
# limnium-cli/tests/format_compat/vaults/<version>/ with a FIXTURE.json.
#
# `cargo test -p limnium-cli --test format_compat` then proves that the
# current binary still opens, lists, searches, verifies, and restores every
# captured version byte-for-byte (docs/format-support.md).
#
# Run this once per release whose format/catalog version should stay
# readable, from the tagged commit:
#
#   scripts/format-fixture.sh X.Y.Z                     # build + capture
#   scripts/format-fixture.sh X.Y.Z --bin-dir dist/bin   # prebuilt binary
#   scripts/format-fixture.sh X.Y.Z --force              # replace a fixture
#
# Lock files are never captured (they are runtime state, not format).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FIXTURES_DIR="${REPO_ROOT}/limnium-cli/tests/format_compat/vaults"

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

VERSION=""
BIN_DIR=""
FORCE=0

if [[ $# -lt 1 ]]; then usage >&2; exit 2; fi
VERSION="$1"; shift
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir) [[ $# -ge 2 ]] || { echo "error: --bin-dir needs a value" >&2; exit 2; }; BIN_DIR="$2"; shift 2 ;;
        --force) FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done
VERSION="${VERSION#v}"
if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: version '${VERSION}' is not x.y.z SemVer" >&2
    exit 1
fi
DEST="${FIXTURES_DIR}/${VERSION}"
if [[ -e "${DEST}" && "${FORCE}" -ne 1 ]]; then
    echo "error: fixture ${DEST} exists (pass --force to replace it)" >&2
    exit 1
fi

if [[ -z "${BIN_DIR}" ]]; then
    echo "=== Building limnium (release) ===" >&2
    cargo build --release --locked --manifest-path "${REPO_ROOT}/Cargo.toml" -p limnium-cli --bin limnium
    BIN_DIR="${REPO_ROOT}/target/release"
fi
if [[ ! -x "${BIN_DIR}/limnium" ]]; then
    echo "error: ${BIN_DIR}/limnium is not executable" >&2
    exit 1
fi
LIMNIUM="${BIN_DIR}/limnium"
APP_VERSION="$("${LIMNIUM}" --version | awk '{print $2}')"
ENGINE_VERSION="$(awk '/^name = "limnifs-core"$/ { getline; gsub(/"/, "", $3); print $3; exit }' "${REPO_ROOT}/Cargo.lock")"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/limnium-format-fixture.XXXXXX")"
trap 'rm -rf "${WORK}"' EXIT
SRC="${WORK}/src"
VAULT="${WORK}/vault"
mkdir -p "${SRC}/docs" "${SRC}/data" "${VAULT}"

# Deterministic source tree: two text files and one 128 KiB pseudo-random
# binary (so the fixture exercises slab drops, not only inline manifests).
printf 'Limnium format fixture %s\n' "${VERSION}" > "${SRC}/README.md"
printf 'line one\nline two\n' > "${SRC}/docs/notes.txt"
python3 - "${SRC}/data/pseudo-random-128k.bin" <<'PY'
import sys
state = 0x9E3779B97F4A7C15
out = bytearray()
while len(out) < 131_072:
    state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
    out += state.to_bytes(8, "big")
with open(sys.argv[1], "wb") as handle:
    handle.write(out[:131_072])
PY

echo "=== Capturing fixture ${VERSION} with limnium ${APP_VERSION} (engine ${ENGINE_VERSION}) ===" >&2
"${LIMNIUM}" --vault "${VAULT}" init --json >/dev/null
"${LIMNIUM}" --vault "${VAULT}" backup "${SRC}" --tag "format-fixture-${VERSION}" --json >/dev/null
"${LIMNIUM}" --vault "${VAULT}" verify --json >/dev/null

rm -rf "${DEST}"
mkdir -p "${DEST}/vault" "${DEST}/expected"
# Lock files are runtime state; everything else is format.
( cd "${VAULT}" && find . -type f ! -name '*.lock' -print0 | cpio -pdm0 --quiet "${DEST}/vault" )
( cd "${SRC}" && find . -type f -print0 | cpio -pdm0 --quiet "${DEST}/expected" )

python3 - "${DEST}" "${VERSION}" "${APP_VERSION}" "${ENGINE_VERSION}" <<'PY'
import hashlib, json, pathlib, sys
dest, version, app_version, engine_version = sys.argv[1:5]
expected = dest_path = pathlib.Path(dest) / "expected"
files = {
    str(path.relative_to(expected)): hashlib.sha256(path.read_bytes()).hexdigest()
    for path in sorted(expected.rglob("*"))
    if path.is_file()
}
vault_files = sorted(
    str(path.relative_to(pathlib.Path(dest) / "vault"))
    for path in (pathlib.Path(dest) / "vault").rglob("*")
    if path.is_file()
)
manifest = {
    "schema": 1,
    "version": version,
    "captured_with": {"limnium": app_version, "limnifs_core": engine_version},
    "source": "scripts/format-fixture.sh (deterministic; see docs/format-support.md)",
    "expected_sha256": files,
    "vault_files": vault_files,
}
(pathlib.Path(dest) / "FIXTURE.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY

echo "=== Fixture written: ${DEST} ===" >&2
du -sh "${DEST}/vault" >&2
echo "Commit it with the release that produced it (docs/format-support.md)." >&2
