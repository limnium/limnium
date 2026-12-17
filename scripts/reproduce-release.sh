#!/usr/bin/env bash
# scripts/reproduce-release.sh
#
# Reproduce a published Limnium release locally and compare the unsigned
# Mach-O slices against the published DMG. Signatures, notarization
# tickets, and DMG filesystem metadata are expected to differ; the code
# itself must match the source at the tag.
#
# Usage:
#   scripts/reproduce-release.sh <tag> [options]
#
# Options:
#   --repo-url URL         Git URL (default: https://github.com/limnium/limnium.git)
#   --source-dir DIR       Build from an existing checkout instead of cloning
#   --published-dmg FILE   Use a local DMG instead of downloading it
#   --published-app DIR    Compare against an extracted Limnium.app instead of
#                          mounting a DMG (offline / sandbox-friendly)
#   --workdir DIR          Working directory (kept; default: a temp dir)
#   --host-only            Build only the host architecture (still compares
#                          the host slice of the universal published binary)
#   -h, --help             Show this help
#
# Reproducible-build environment applied to the local build:
#   SOURCE_DATE_EPOCH=<tag commit time>, ZERO_AR_DATE=1, TZ=UTC, LC_ALL=C,
#   cargo --locked --release, --remap-path-prefix=<repo>=/limnium and
#   $HOME/.cargo=/cargo (see docs/release.md).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
fi

case "$1" in
    -h|--help) usage; exit 0 ;;
esac

RAW_VERSION="$1"
shift

REPO_URL="https://github.com/limnium/limnium.git"
SOURCE_DIR=""
PUBLISHED_DMG=""
PUBLISHED_APP_INPUT=""
WORKDIR=""
HOST_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo-url)
            [[ $# -ge 2 ]] || { echo "error: --repo-url needs a value" >&2; exit 2; }
            REPO_URL="$2"; shift 2 ;;
        --source-dir)
            [[ $# -ge 2 ]] || { echo "error: --source-dir needs a value" >&2; exit 2; }
            SOURCE_DIR="$2"; shift 2 ;;
        --published-dmg)
            [[ $# -ge 2 ]] || { echo "error: --published-dmg needs a value" >&2; exit 2; }
            PUBLISHED_DMG="$2"; shift 2 ;;
        --published-app)
            [[ $# -ge 2 ]] || { echo "error: --published-app needs a value" >&2; exit 2; }
            PUBLISHED_APP_INPUT="$2"; shift 2 ;;
        --workdir)
            [[ $# -ge 2 ]] || { echo "error: --workdir needs a value" >&2; exit 2; }
            WORKDIR="$2"; shift 2 ;;
        --host-only) HOST_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

TAG="v${RAW_VERSION#v}"
VERSION="${TAG#v}"
if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
    echo "error: '${RAW_VERSION}' doesn't look like a release tag (vx.y.z)" >&2
    exit 2
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: reproduce-release.sh must run on macOS" >&2
    exit 1
fi

if [[ -z "${WORKDIR}" ]]; then
    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/limnium-reproduce.XXXXXX")"
    CLEAN_WORKDIR=1
else
    mkdir -p "${WORKDIR}"
    CLEAN_WORKDIR=0
fi
MOUNT="${WORKDIR}/mnt"
MOUNTED=0
cleanup() {
    if [[ "${MOUNTED}" -eq 1 ]]; then
        hdiutil detach "${MOUNT}" -quiet -force >/dev/null 2>&1 || true
    fi
    if [[ "${CLEAN_WORKDIR}" -eq 1 ]]; then
        rm -rf "${WORKDIR}"
    fi
}
trap cleanup EXIT

if [[ -n "${SOURCE_DIR}" ]]; then
    SRC="$(cd "${SOURCE_DIR}" && pwd)"
else
    echo "-> Cloning ${TAG} from ${REPO_URL}"
    git clone --depth 1 --branch "${TAG}" "${REPO_URL}" "${WORKDIR}/src"
    SRC="${WORKDIR}/src"
fi

SOURCE_DATE_EPOCH="$(git -C "${SRC}" log -1 --format=%ct)"
if ! [[ "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
    echo "error: could not determine tag commit timestamp in ${SRC}" >&2
    exit 1
fi
echo "-> SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"

if [[ -z "${PUBLISHED_APP_INPUT}" ]]; then
    if [[ -n "${PUBLISHED_DMG}" ]]; then
        PUBLISHED_DMG="$(cd "$(dirname "${PUBLISHED_DMG}")" && pwd)/$(basename "${PUBLISHED_DMG}")"
        echo "-> Using local published DMG: ${PUBLISHED_DMG}"
    else
        PUBLISHED_DMG="${WORKDIR}/published.dmg"
        PUBLISHED_URL="https://github.com/limnium/limnium/releases/download/${TAG}/Limnium-${VERSION}.dmg"
        echo "-> Downloading published DMG: ${PUBLISHED_URL}"
        curl -sSfL -o "${PUBLISHED_DMG}" "${PUBLISHED_URL}"
    fi
    if [[ ! -f "${PUBLISHED_DMG}" ]]; then
        echo "error: published DMG not found: ${PUBLISHED_DMG}" >&2
        exit 1
    fi
fi

echo "-> Building locally (unsigned, reproducible flags)"
export SOURCE_DATE_EPOCH
export ZERO_AR_DATE=1
export TZ=UTC
export LC_ALL=C
if [[ "${HOST_ONLY}" -eq 1 ]]; then
    ( cd "${SRC}" && ./scripts/package-macos-app.sh --unsigned --no-self-test \
        --host-only --output "${WORKDIR}/local" --version "${VERSION}" )
else
    ( cd "${SRC}" && ./scripts/package-macos-app.sh --unsigned --no-self-test \
        --output "${WORKDIR}/local" --version "${VERSION}" )
fi
LOCAL_APP="${WORKDIR}/local/Limnium.app"
if [[ ! -d "${LOCAL_APP}" ]]; then
    echo "error: local build did not produce ${LOCAL_APP}" >&2
    exit 1
fi

if [[ -n "${PUBLISHED_APP_INPUT}" ]]; then
    PUBLISHED_APP="$(cd "$(dirname "${PUBLISHED_APP_INPUT}")" && pwd)/$(basename "${PUBLISHED_APP_INPUT}")"
    echo "-> Using local published app bundle: ${PUBLISHED_APP}"
    if [[ ! -d "${PUBLISHED_APP}" ]]; then
        echo "error: published app bundle not found: ${PUBLISHED_APP}" >&2
        exit 1
    fi
else
    mkdir -p "${MOUNT}"
    echo "-> Mounting published DMG"
    hdiutil attach "${PUBLISHED_DMG}" -nobrowse -quiet -mountpoint "${MOUNT}"
    MOUNTED=1
    PUBLISHED_APP="${MOUNT}/Limnium.app"
    if [[ ! -d "${PUBLISHED_APP}" ]]; then
        echo "error: published DMG does not contain Limnium.app at its root" >&2
        exit 1
    fi
fi

HOST_ARCH="$(uname -m)"
strip_and_hash() {
    local src="$1" dest="$2"
    cp "${src}" "${dest}"
    chmod u+w "${dest}"
    # Apple's timestamped signature blob is not reproducible; strip it.
    codesign --remove-signature "${dest}" >/dev/null 2>&1 || true
    archs="$(lipo -archs "${dest}" 2>/dev/null || true)"
    if [[ " ${archs} " == *" ${HOST_ARCH} "* ]]; then
        if lipo "${dest}" -thin "${HOST_ARCH}" -output "${dest}.thin" >/dev/null 2>&1; then
            mv "${dest}.thin" "${dest}"
        fi
    fi
    python3 "${SCRIPT_DIR}/macho-unsigned-hash.py" "${dest}"
}

echo "-> Comparing unsigned ${HOST_ARCH} Mach-O slices"
MISMATCHES=0
for spec in "Limnium:Contents/MacOS/Limnium" "limnium:Contents/Helpers/limnium" "limniumd:Contents/Helpers/limniumd"; do
    bin="${spec%%:*}"
    rel="${spec##*:}"
    local_bin="${LOCAL_APP}/${rel}"
    published_bin="${PUBLISHED_APP}/${rel}"
    if [[ ! -f "${local_bin}" || ! -f "${published_bin}" ]]; then
        echo "  ${bin}: missing binary (local=${local_bin} published=${published_bin})"
        MISMATCHES=$((MISMATCHES + 1))
        continue
    fi
    local_hash="$(strip_and_hash "${local_bin}" "${WORKDIR}/local-${bin}")"
    published_hash="$(strip_and_hash "${published_bin}" "${WORKDIR}/pub-${bin}")"
    if [[ "${local_hash}" == "${published_hash}" ]]; then
        echo "  ${bin}: MATCH ${local_hash}"
    else
        echo "  ${bin}: MISMATCH"
        echo "    local:     ${local_hash}"
        echo "    published: ${published_hash}"
        MISMATCHES=$((MISMATCHES + 1))
    fi
done

if [[ "${MISMATCHES}" -eq 0 ]]; then
    echo
    echo "MATCH — published ${TAG} corresponds to the source at that tag."
    echo "Known non-reproducible parts are excluded: code signature, notarization ticket, DMG metadata."
    exit 0
fi
echo
echo "MISMATCH — see docs/release.md (Reproducible builds) for known sources of nondeterminism."
echo "Common causes: different Rust toolchain, missing arch slice (use universal), dirty source tree."
exit 1
