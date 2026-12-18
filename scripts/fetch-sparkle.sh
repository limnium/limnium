#!/usr/bin/env bash
# scripts/fetch-sparkle.sh
#
# Fetch, checksum-verify, and cache the pinned Sparkle 2 distribution
# (Sparkle.framework + bin/sign_update etc.). Nothing is vendored in the
# repository: the framework is downloaded once into a build cache and
# reused by scripts/package-macos-app.sh and .github/workflows/release.yml.
#
# Usage:
#   scripts/fetch-sparkle.sh [--dist | --framework | --bin-dir]
#                            [--version X.Y.Z] [--cache-dir DIR]
#                            [--tarball FILE] [--quiet]
#
# Prints the requested path (default: the extracted distribution dir) on
# stdout; progress/warnings go to stderr.
#
# Environment:
#   SPARKLE_VERSION          Sparkle release to fetch (default: 2.11.0)
#   SPARKLE_TARBALL_SHA256   Override expected SHA-256 (required for
#                            versions other than the pinned ones)
#   SPARKLE_TARBALL_FILE     Local tarball to use instead of downloading
#   SPARKLE_CACHE_DIR        Cache root (default: <repo>/build/sparkle)
#   SPARKLE_RELEASE_BASE_URL Override download base URL
#
# Pinned SHA-256 (from the official GitHub release asset digest):
#   2.11.0 Sparkle-2.11.0.tar.xz
#   34940e60a4f8a0b1c3bcbb8a6ecc15a0708b55d0b667e9a3bfc732df354bb89e

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE="dist"
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.0}"
CACHE_DIR="${SPARKLE_CACHE_DIR:-${REPO_ROOT}/build/sparkle}"
TARBALL_FILE="${SPARKLE_TARBALL_FILE:-}"
RELEASE_BASE_URL="${SPARKLE_RELEASE_BASE_URL:-https://github.com/sparkle-project/Sparkle/releases/download}"
QUIET=0

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dist) MODE="dist"; shift ;;
        --framework) MODE="framework"; shift ;;
        --bin-dir) MODE="bin-dir"; shift ;;
        --version)
            [[ $# -ge 2 ]] || { echo "error: --version needs a value" >&2; exit 2; }
            SPARKLE_VERSION="$2"; shift 2 ;;
        --cache-dir)
            [[ $# -ge 2 ]] || { echo "error: --cache-dir needs a value" >&2; exit 2; }
            CACHE_DIR="$2"; shift 2 ;;
        --tarball)
            [[ $# -ge 2 ]] || { echo "error: --tarball needs a value" >&2; exit 2; }
            TARBALL_FILE="$2"; shift 2 ;;
        --quiet) QUIET=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "${SPARKLE_VERSION}" in
    2.11.0)
        PINNED_SHA256="34940e60a4f8a0b1c3bcbb8a6ecc15a0708b55d0b667e9a3bfc732df354bb89e"
        ;;
    *)
        PINNED_SHA256=""
        ;;
esac
EXPECTED_SHA256="${SPARKLE_TARBALL_SHA256:-${PINNED_SHA256}}"
if [[ -z "${EXPECTED_SHA256}" ]]; then
    echo "error: Sparkle ${SPARKLE_VERSION} is not pinned; set SPARKLE_TARBALL_SHA256" >&2
    exit 1
fi
if ! [[ "${EXPECTED_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: SPARKLE_TARBALL_SHA256 must be a lowercase hex SHA-256" >&2
    exit 1
fi

log() {
    if [[ "${QUIET}" -eq 0 ]]; then
        echo "$*" >&2
    fi
}

DIST_DIR="${CACHE_DIR}/${SPARKLE_VERSION}"

sha256_file() {
    shasum -a 256 "$1" | awk '{print $1}'
}

verify_tarball() {
    local path="$1" actual
    actual="$(sha256_file "${path}")"
    if [[ "${actual}" != "${EXPECTED_SHA256}" ]]; then
        echo "error: Sparkle tarball checksum mismatch for ${path}" >&2
        echo "       expected ${EXPECTED_SHA256}" >&2
        echo "       actual   ${actual}" >&2
        return 1
    fi
}

# Reuse an already-extracted, presumably verified distribution.
if [[ -d "${DIST_DIR}/Sparkle.framework" && -x "${DIST_DIR}/bin/sign_update" ]]; then
    log "using cached Sparkle ${SPARKLE_VERSION} at ${DIST_DIR}"
else
    TARBALL_NAME="Sparkle-${SPARKLE_VERSION}.tar.xz"
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/limnium-sparkle.XXXXXX")"
    trap 'rm -rf "${WORK_DIR}"' EXIT
    TARBALL="${WORK_DIR}/${TARBALL_NAME}"
    if [[ -n "${TARBALL_FILE}" ]]; then
        if [[ ! -f "${TARBALL_FILE}" ]]; then
            echo "error: Sparkle tarball not found: ${TARBALL_FILE}" >&2
            exit 1
        fi
        cp "${TARBALL_FILE}" "${TARBALL}"
        log "using local Sparkle tarball ${TARBALL_FILE}"
    else
        URL="${RELEASE_BASE_URL}/${SPARKLE_VERSION}/${TARBALL_NAME}"
        log "fetching Sparkle ${SPARKLE_VERSION} from ${URL}"
        if ! curl -sSfL --retry 3 --retry-delay 2 -o "${TARBALL}" "${URL}"; then
            echo "error: failed to download ${URL}" >&2
            exit 1
        fi
    fi
    verify_tarball "${TARBALL}"
    EXTRACT_DIR="${WORK_DIR}/extract"
    mkdir -p "${EXTRACT_DIR}"
    if ! tar -xJf "${TARBALL}" -C "${EXTRACT_DIR}"; then
        echo "error: failed to extract ${TARBALL_NAME}" >&2
        exit 1
    fi
    if [[ ! -d "${EXTRACT_DIR}/Sparkle.framework" || ! -x "${EXTRACT_DIR}/bin/sign_update" ]]; then
        echo "error: ${TARBALL_NAME} does not contain Sparkle.framework and bin/sign_update" >&2
        exit 1
    fi
    mkdir -p "${CACHE_DIR}"
    STAGE_DIR="${CACHE_DIR}/.${SPARKLE_VERSION}.stage.$$"
    rm -rf "${STAGE_DIR}"
    mkdir -p "${STAGE_DIR}"
    # Keep only what packaging and release signing need (skip Symbols and
    # the sample app to keep the cache small).
    cp -R "${EXTRACT_DIR}/Sparkle.framework" "${STAGE_DIR}/Sparkle.framework"
    mkdir -p "${STAGE_DIR}/bin"
    cp -R "${EXTRACT_DIR}/bin/." "${STAGE_DIR}/bin/"
    printf '%s  %s\n' "${EXPECTED_SHA256}" "${TARBALL_NAME}" > "${STAGE_DIR}/.verified.sha256"
    if [[ -e "${DIST_DIR}" ]]; then
        rm -rf "${DIST_DIR}"
    fi
    mv "${STAGE_DIR}" "${DIST_DIR}"
    rm -rf "${WORK_DIR}"
    trap - EXIT
    log "cached Sparkle ${SPARKLE_VERSION} at ${DIST_DIR}"
fi

case "${MODE}" in
    dist) echo "${DIST_DIR}" ;;
    framework) echo "${DIST_DIR}/Sparkle.framework" ;;
    bin-dir) echo "${DIST_DIR}/bin" ;;
esac
