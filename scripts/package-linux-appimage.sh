#!/usr/bin/env bash
# scripts/package-linux-appimage.sh
#
# Package the Linux GPUI desktop app as a deterministic AppImage:
#   AppDir/AppRun                 starts bin/limnium-app
#   AppDir/bin/limnium-app        GPUI desktop app
#   AppDir/bin/limnium            command-line client (helper next to the app)
#   AppDir/bin/limniumd           resident daemon (helper next to the app)
#   AppDir/limnium.desktop        from packaging/linux/limnium.desktop
#   AppDir/limnium.png           256px icon extracted from packaging/macos/AppIcon.icns
#   AppDir/.DirIcon               same icon (AppImage metadata)
#   AppDir/usr/share/applications/limnium.desktop
#   AppDir/usr/share/icons/hicolor/256x256/apps/limnium.png
#
# Output:
#   <output>/limnium-<version>-<arch>.AppImage   (when appimagetool is available)
#   <output>/<checksums-name>                    updated with the AppImage hash
#
# appimagetool discovery: $APPIMAGETOOL, else `appimagetool` on PATH.
# When neither exists the script still stages the AppDir (printed, and kept
# with --appdir-dir), prints the download guidance and exits 0 gracefully.
# CI downloads appimagetool and sets APPIMAGETOOL + APPIMAGE_EXTRACT_AND_RUN=1
# (the latter lets an appimagetool AppImage run without FUSE in containers).
#
# Reproducibility: SOURCE_DATE_EPOCH (default: last git commit time),
# TZ=UTC, LC_ALL=C, fixed file modes and mtimes. The AppImage itself is
# best-effort deterministic (appimagetool/squashfs may embed timestamps).
#
# Usage:
#   scripts/package-linux-appimage.sh [options]
#
# Options:
#   --output DIR               Output directory (default: <repo>/dist)
#   --version X.Y.Z            Release version (default: workspace version)
#   --arch ARCH                Artifact arch: x86_64 or aarch64
#                              (default: host arch, normalized)
#   --bin-dir DIR              Read prebuilt binaries from DIR
#                              (requires --skip-build; default: target/release)
#   --skip-build               Reuse existing release binaries (no cargo build)
#   --icon FILE                Use FILE (PNG) instead of extracting the icon
#                              from packaging/macos/AppIcon.icns
#   --appdir-dir DIR           Keep the staged AppDir at DIR (must not exist
#                              or be empty)
#   --checksums-name NAME      Checksum file to update (default: SHA256SUMS-linux)
#   --no-checksum              Do not touch the checksum file
#   --dry-run                  Print the plan and exit without writing files
#   -h, --help                 Show this help
#
# Environment:
#   APPIMAGETOOL (path to appimagetool), APPIMAGE_EXTRACT_AND_RUN,
#   CARGO (default: cargo), CARGO_TARGET_DIR, SOURCE_DATE_EPOCH

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

OUTPUT_DIR="${REPO_ROOT}/dist"
VERSION=""
ARCH=""
BIN_DIR=""
SKIP_BUILD=0
DRY_RUN=0
ICON_FILE=""
APPDIR_OUT=""
CHECKSUMS_NAME="SHA256SUMS-linux"
NO_CHECKSUM=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)
            [[ $# -ge 2 ]] || { echo "error: --output needs a value" >&2; exit 2; }
            OUTPUT_DIR="$2"; shift 2 ;;
        --version)
            [[ $# -ge 2 ]] || { echo "error: --version needs a value" >&2; exit 2; }
            VERSION="$2"; shift 2 ;;
        --arch)
            [[ $# -ge 2 ]] || { echo "error: --arch needs a value" >&2; exit 2; }
            ARCH="$2"; shift 2 ;;
        --bin-dir)
            [[ $# -ge 2 ]] || { echo "error: --bin-dir needs a value" >&2; exit 2; }
            BIN_DIR="$2"; shift 2 ;;
        --icon)
            [[ $# -ge 2 ]] || { echo "error: --icon needs a value" >&2; exit 2; }
            ICON_FILE="$2"; shift 2 ;;
        --appdir-dir)
            [[ $# -ge 2 ]] || { echo "error: --appdir-dir needs a value" >&2; exit 2; }
            APPDIR_OUT="$2"; shift 2 ;;
        --checksums-name)
            [[ $# -ge 2 ]] || { echo "error: --checksums-name needs a value" >&2; exit 2; }
            CHECKSUMS_NAME="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --no-checksum) NO_CHECKSUM=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -n "${CHECKSUMS_NAME}" && ! "${CHECKSUMS_NAME}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "error: invalid --checksums-name: ${CHECKSUMS_NAME}" >&2
    exit 2
fi
if [[ -n "${BIN_DIR}" && "${SKIP_BUILD}" -eq 0 ]]; then
    echo "error: --bin-dir requires --skip-build" >&2
    exit 2
fi

workspace_version() {
    awk '
        /^\[workspace\.package\]/ { in_section = 1; next }
        /^\[/ { in_section = 0 }
        in_section && $1 == "version" {
            gsub(/"/, "", $3); print $3; exit
        }
    ' "${REPO_ROOT}/Cargo.toml"
}

normalize_arch() {
    case "$1" in
        x86_64|amd64|x64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) echo "$1" ;;
    esac
}

WS_VERSION="$(workspace_version)"
if [[ -z "${VERSION}" ]]; then
    VERSION="${WS_VERSION}"
fi
if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
    echo "error: version '${VERSION}' is not x.y.z SemVer" >&2
    exit 1
fi
if [[ "${VERSION}" != "${WS_VERSION}" \
    && "${VERSION}" != "${WS_VERSION}-"* \
    && "${VERSION}" != "${WS_VERSION}+"* ]]; then
    echo "error: version mismatch: workspace Cargo.toml is ${WS_VERSION}, requested ${VERSION}" >&2
    echo "       Version numbers are owner-gated — bump Cargo.toml on a PR before tagging." >&2
    exit 1
fi

HOST_ARCH="$(normalize_arch "$(uname -m)")"
if [[ -z "${ARCH}" ]]; then
    ARCH="${HOST_ARCH}"
fi
ARCH="$(normalize_arch "${ARCH}")"
if ! [[ "${ARCH}" =~ ^[A-Za-z0-9_]+$ ]]; then
    echo "error: invalid --arch '${ARCH}'" >&2
    exit 1
fi

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
if [[ "${TARGET_DIR}" != /* ]]; then
    TARGET_DIR="${REPO_ROOT}/${TARGET_DIR}"
fi
if [[ -z "${BIN_DIR}" ]]; then
    BIN_DIR="${TARGET_DIR}/release"
fi
if [[ "${BIN_DIR}" != /* ]]; then
    BIN_DIR="${REPO_ROOT}/${BIN_DIR}"
fi

APPIMAGE_NAME="limnium-${VERSION}-${ARCH}.AppImage"
APPIMAGE_PATH="${OUTPUT_DIR}/${APPIMAGE_NAME}"
DESKTOP_FILE="${REPO_ROOT}/packaging/linux/limnium.desktop"
ICNS_FILE="${REPO_ROOT}/packaging/macos/AppIcon.icns"
APP_BIN="${BIN_DIR}/limnium-app"
CLI_BIN="${BIN_DIR}/limnium"
DAEMON_BIN="${BIN_DIR}/limniumd"

appimagetool_path() {
    if [[ -n "${APPIMAGETOOL:-}" ]]; then
        printf '%s\n' "${APPIMAGETOOL}"
        return 0
    fi
    command -v appimagetool 2>/dev/null || true
}

TOOL="$(appimagetool_path)"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "DRY-RUN: Limnium Linux AppImage plan"
    echo "  version:    ${VERSION}"
    echo "  arch:       ${ARCH} (host ${HOST_ARCH})"
    echo "  output:     ${OUTPUT_DIR}/${APPIMAGE_NAME}"
    echo "  bin dir:    ${BIN_DIR}"
    if [[ "${SKIP_BUILD}" -eq 1 ]]; then
        echo "  build:      skipped (--skip-build)"
    else
        echo "  build:      cargo build --release --locked -p limnium-cli --bins -p limnium-app"
    fi
    echo "  desktop:    ${DESKTOP_FILE}"
    if [[ -n "${ICON_FILE}" ]]; then
        echo "  icon:       ${ICON_FILE}"
    else
        echo "  icon:       ${ICNS_FILE} (ic08 256px PNG)"
    fi
    if [[ -n "${TOOL}" && -x "${TOOL}" ]]; then
        echo "  appimagetool: ${TOOL}"
    else
        echo "  appimagetool: not found — AppImage will be skipped gracefully"
    fi
    if [[ "${NO_CHECKSUM}" -eq 1 || -z "${CHECKSUMS_NAME}" ]]; then
        echo "  checksums:  not updated"
    else
        echo "  checksums:  ${OUTPUT_DIR}/${CHECKSUMS_NAME}"
    fi
    echo "Planned AppDir:"
    echo "  AppRun, limnium.desktop, limnium.png, .DirIcon"
    echo "  bin/limnium-app, bin/limnium, bin/limniumd"
    echo "  usr/share/applications/limnium.desktop"
    echo "  usr/share/icons/hicolor/256x256/apps/limnium.png"
    echo "DRY-RUN: complete (no files written)"
    exit 0
fi

for required in "${DESKTOP_FILE}"; do
    if [[ ! -f "${required}" ]]; then
        echo "error: missing required packaging file: ${required}" >&2
        exit 1
    fi
done
if [[ -n "${ICON_FILE}" ]]; then
    if [[ ! -f "${ICON_FILE}" ]]; then
        echo "error: --icon file not found: ${ICON_FILE}" >&2
        exit 1
    fi
elif [[ ! -f "${ICNS_FILE}" ]]; then
    echo "error: missing app icon source: ${ICNS_FILE}" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 is required to extract the app icon" >&2
    exit 1
fi
if [[ -n "${APPDIR_OUT}" && -d "${APPDIR_OUT}" ]] \
    && [[ -n "$(ls -A "${APPDIR_OUT}" 2>/dev/null)" ]]; then
    echo "error: --appdir-dir ${APPDIR_OUT} already exists and is not empty" >&2
    exit 1
fi

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${REPO_ROOT}" log -1 --format=%ct 2>/dev/null || echo 0)}"
if ! [[ "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
    echo "error: SOURCE_DATE_EPOCH must be a Unix timestamp, got '${SOURCE_DATE_EPOCH}'" >&2
    exit 1
fi
export TZ=UTC
export LC_ALL=C

# ------------------------------------------------------------------
# Build (host arch, release, locked) when binaries are not reused
# ------------------------------------------------------------------
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    if [[ "${ARCH}" != "${HOST_ARCH}" ]]; then
        echo "error: cross-building an AppImage for ${ARCH} on ${HOST_ARCH} is not configured; build on a matching host or pass --skip-build --bin-dir" >&2
        exit 1
    fi
    CARGO="${CARGO:-cargo}"
    if ! command -v "${CARGO}" >/dev/null 2>&1; then
        echo "error: cargo not found (${CARGO})" >&2
        exit 1
    fi
    RUSTFLAGS="${RUSTFLAGS:-}"
    RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }--remap-path-prefix=${REPO_ROOT}=/limnium --remap-path-prefix=${HOME:-/root}/.cargo=/cargo"
    export RUSTFLAGS

    echo "=== Building Linux release binaries (limnium, limniumd, limnium-app) ==="
    "${CARGO}" build --release --locked --manifest-path "${REPO_ROOT}/Cargo.toml" \
        -p limnium-cli --bins -p limnium-app
fi

for bin in "${APP_BIN}" "${CLI_BIN}" "${DAEMON_BIN}"; do
    if [[ ! -f "${bin}" ]]; then
        echo "error: missing Linux binary ${bin} (build with --skip-build omitted or run package-linux.sh --with-app first)" >&2
        exit 1
    fi
done

mkdir -p "${OUTPUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/limnium-appimage.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

if [[ -n "${APPDIR_OUT}" ]]; then
    APPDIR="${APPDIR_OUT}"
else
    APPDIR="${WORK_DIR}/AppDir"
fi
mkdir -p "${APPDIR}/bin" "${APPDIR}/usr/share/applications" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps"

cp "${APP_BIN}" "${APPDIR}/bin/limnium-app"
cp "${CLI_BIN}" "${APPDIR}/bin/limnium"
cp "${DAEMON_BIN}" "${APPDIR}/bin/limniumd"
chmod 0755 "${APPDIR}/bin/limnium-app" "${APPDIR}/bin/limnium" "${APPDIR}/bin/limniumd"

cp "${DESKTOP_FILE}" "${APPDIR}/limnium.desktop"
cp "${DESKTOP_FILE}" "${APPDIR}/usr/share/applications/limnium.desktop"
chmod 0644 "${APPDIR}/limnium.desktop" "${APPDIR}/usr/share/applications/limnium.desktop"

if [[ -n "${ICON_FILE}" ]]; then
    cp "${ICON_FILE}" "${APPDIR}/limnium.png"
else
    # Extract the 256px PNG-backed `ic08` entry from the committed .icns so
    # the Linux icon stays in sync with the macOS app icon (stdlib only).
    python3 - "${ICNS_FILE}" "${APPDIR}/limnium.png" <<'PY'
import struct
import sys

src, dest = sys.argv[1:3]
data = open(src, "rb").read()
if data[:4] != b"icns":
    sys.exit("error: %s is not an ICNS file" % src)
entry = None
offset = 8
while offset + 8 <= len(data):
    kind = data[offset:offset + 4]
    size = struct.unpack(">I", data[offset + 4:offset + 8])[0]
    if size < 8 or offset + size > len(data):
        sys.exit("error: malformed ICNS entry in %s" % src)
    if kind == b"ic08":
        entry = data[offset + 8:offset + size]
        break
    offset += size
if entry is None or not entry.startswith(b"\x89PNG\r\n\x1a\n"):
    sys.exit("error: %s has no PNG-backed 256px (ic08) icon entry" % src)
with open(dest, "wb") as handle:
    handle.write(entry)
PY
fi
cp "${APPDIR}/limnium.png" "${APPDIR}/.DirIcon"
cp "${APPDIR}/limnium.png" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/limnium.png"
chmod 0644 "${APPDIR}/limnium.png" "${APPDIR}/.DirIcon" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps/limnium.png"

cat > "${APPDIR}/AppRun" <<'APPRUN'
#!/bin/sh
HERE="${APPDIR:-$(dirname "$(readlink -f "$0")")}"
export PATH="${HERE}/bin:${PATH}"
exec "${HERE}/bin/limnium-app" "$@"
APPRUN
chmod 0755 "${APPDIR}/AppRun"

# Deterministic mtimes for every staged path.
if date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S' >/dev/null 2>&1; then
    STAMP="$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S')"
else
    STAMP="$(date -u -r "${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S')"
fi
TZ=UTC find "${APPDIR}" -exec touch -t "${STAMP}" {} +

echo "=== Staged AppDir: ${APPDIR} ==="

if [[ -z "${TOOL}" || ! -x "${TOOL}" ]]; then
    echo "note: appimagetool not found — skipping AppImage (AppDir staged at ${APPDIR})" >&2
    echo "      install appimagetool or set APPIMAGETOOL, e.g.:" >&2
    echo "      https://github.com/AppImage/AppImageKit/releases/download/continuous/appimagetool-${ARCH}.AppImage" >&2
    echo "      (set APPIMAGE_EXTRACT_AND_RUN=1 to run the AppImage tool without FUSE)" >&2
    exit 0
fi

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

export ARCH
export SOURCE_DATE_EPOCH
export APPIMAGE_EXTRACT_AND_RUN="${APPIMAGE_EXTRACT_AND_RUN:-1}"
APPIMAGE_TMP="${WORK_DIR}/${APPIMAGE_NAME}"
if ! "${TOOL}" --no-appstream "${APPDIR}" "${APPIMAGE_TMP}"; then
    echo "warning: appimagetool failed; skipping AppImage (AppDir staged at ${APPDIR})" >&2
    exit 0
fi
mv -f "${APPIMAGE_TMP}" "${APPIMAGE_PATH}"
chmod 0755 "${APPIMAGE_PATH}"
echo "built AppImage: ${APPIMAGE_NAME}"

if [[ "${NO_CHECKSUM}" -eq 0 && -n "${CHECKSUMS_NAME}" ]]; then
    CHECKSUMS_PATH="${OUTPUT_DIR}/${CHECKSUMS_NAME}"
    CHECKSUM_TMP="${WORK_DIR}/checksums.txt"
    if [[ -f "${CHECKSUMS_PATH}" ]]; then
        awk -v name="${APPIMAGE_NAME}" '$2 != name' "${CHECKSUMS_PATH}" > "${CHECKSUM_TMP}"
    else
        : > "${CHECKSUM_TMP}"
    fi
    printf '%s  %s\n' "$(sha256_of "${APPIMAGE_PATH}")" "${APPIMAGE_NAME}" >> "${CHECKSUM_TMP}"
    mv -f "${CHECKSUM_TMP}" "${CHECKSUMS_PATH}"
    echo "updated checksums: ${CHECKSUMS_PATH}"
fi

echo "=== Linux AppImage complete ==="
echo "  appimage:  ${APPIMAGE_PATH}"
if [[ "${NO_CHECKSUM}" -eq 0 && -n "${CHECKSUMS_NAME}" ]]; then
    echo "  checksums: ${OUTPUT_DIR}/${CHECKSUMS_NAME}"
fi
