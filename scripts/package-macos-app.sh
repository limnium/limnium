#!/usr/bin/env bash
# scripts/package-macos-app.sh
#
# Assemble Limnium.app from cargo release builds:
#   Contents/MacOS/Limnium          GPUI app (universal when both slices build)
#   Contents/Helpers/limnium        CLI helper
#   Contents/Helpers/limniumd       daemon helper
#                                   (Contents/Helpers, not Contents/MacOS, because
#                                   APFS is case-insensitive: `limnium` would
#                                   collide with `Limnium`.)
#   Contents/Resources/AppIcon.icns
#   Contents/Resources/PrivacyInfo.xcprivacy
#   Contents/Info.plist             from packaging/macos/Info.plist.in
#   Contents/Frameworks/            Sparkle.framework when provided
#
# Signs every Mach-O with Hardened Runtime + packaging/macos/Limnium.entitlements
# when --sign-identity / SIGNING_IDENTITY is given; otherwise ad-hoc signs
# (or skips signing with --unsigned). No Apple secrets are needed locally.
#
# Usage:
#   scripts/package-macos-app.sh [options]
#
# Options:
#   --output DIR              Directory that receives Limnium.app (default: <repo>/dist)
#   --version X.Y.Z           CFBundleShortVersionString (default: workspace version)
#   --build-number N          CFBundleVersion (default: derived from version)
#   --host-only               Build only the host architecture (local testing)
#   --skip-build              Reuse existing target/<triple>/release binaries
#   --sign-identity IDENTITY  codesign identity (default: $SIGNING_IDENTITY if set)
#   --unsigned                Do not codesign at all (no ad-hoc signature)
#   --entitlements FILE       Entitlements plist (default: packaging/macos/Limnium.entitlements)
#   --sparkle-public-key KEY  SUPublicEDKey (default: $SPARKLE_PUBLIC_ED_KEY or placeholder)
#   --sparkle-framework DIR   Sparkle.framework to embed (default: $SPARKLE_FRAMEWORK or
#                             packaging/macos/Sparkle.framework when present)
#   --no-self-test            Skip the `Limnium --self-test` smoke at the end
#   -h, --help                Show this help
#
# Environment:
#   SIGNING_IDENTITY, SPARKLE_PUBLIC_ED_KEY, SPARKLE_FRAMEWORK,
#   CARGO (default: cargo), CARGO_TARGET_DIR, SOURCE_DATE_EPOCH

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

OUTPUT_DIR="${REPO_ROOT}/dist"
VERSION=""
BUILD_NUMBER=""
HOST_ONLY=0
SKIP_BUILD=0
UNSIGNED=0
RUN_SELF_TEST=1
SIGN_IDENTITY="${SIGNING_IDENTITY:-}"
ENTITLEMENTS="${REPO_ROOT}/packaging/macos/Limnium.entitlements"
SPARKLE_PUBLIC_ED_KEY="${SPARKLE_PUBLIC_ED_KEY:-}"
SPARKLE_FRAMEWORK="${SPARKLE_FRAMEWORK:-}"
PLACEHOLDER_SPARKLE_KEY="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)
            [[ $# -ge 2 ]] || { echo "error: --output needs a value" >&2; exit 2; }
            OUTPUT_DIR="$2"; shift 2 ;;
        --version)
            [[ $# -ge 2 ]] || { echo "error: --version needs a value" >&2; exit 2; }
            VERSION="$2"; shift 2 ;;
        --build-number)
            [[ $# -ge 2 ]] || { echo "error: --build-number needs a value" >&2; exit 2; }
            BUILD_NUMBER="$2"; shift 2 ;;
        --sign-identity)
            [[ $# -ge 2 ]] || { echo "error: --sign-identity needs a value" >&2; exit 2; }
            SIGN_IDENTITY="$2"; shift 2 ;;
        --entitlements)
            [[ $# -ge 2 ]] || { echo "error: --entitlements needs a value" >&2; exit 2; }
            ENTITLEMENTS="$2"; shift 2 ;;
        --sparkle-public-key)
            [[ $# -ge 2 ]] || { echo "error: --sparkle-public-key needs a value" >&2; exit 2; }
            SPARKLE_PUBLIC_ED_KEY="$2"; shift 2 ;;
        --sparkle-framework)
            [[ $# -ge 2 ]] || { echo "error: --sparkle-framework needs a value" >&2; exit 2; }
            SPARKLE_FRAMEWORK="$2"; shift 2 ;;
        --host-only) HOST_ONLY=1; shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --unsigned) UNSIGNED=1; shift ;;
        --no-self-test) RUN_SELF_TEST=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: package-macos-app.sh must run on macOS" >&2
    exit 1
fi

CARGO="${CARGO:-cargo}"
if ! command -v "${CARGO}" >/dev/null 2>&1; then
    echo "error: cargo not found (${CARGO})" >&2
    exit 1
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

derive_build_number() {
    local numeric="${1%%[-+]*}"
    local major minor patch rest
    IFS=. read -r major minor patch rest <<< "${numeric}"
    major=$((10#${major:-0}))
    minor=$((10#${minor:-0}))
    patch=$((10#${patch:-0}))
    echo $((major * 1000000 + minor * 1000 + patch))
}

if [[ -z "${VERSION}" ]]; then
    VERSION="$(workspace_version)"
fi
if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
    echo "error: version '${VERSION}' is not x.y.z SemVer" >&2
    exit 1
fi
if [[ -z "${BUILD_NUMBER}" ]]; then
    BUILD_NUMBER="$(derive_build_number "${VERSION}")"
fi
if ! [[ "${BUILD_NUMBER}" =~ ^[0-9]+$ ]]; then
    echo "error: build number '${BUILD_NUMBER}' must be numeric" >&2
    exit 1
fi

if [[ -z "${SPARKLE_PUBLIC_ED_KEY}" ]]; then
    SPARKLE_PUBLIC_ED_KEY="${PLACEHOLDER_SPARKLE_KEY}"
    echo "note: SPARKLE_PUBLIC_ED_KEY not set; using documented placeholder SUPublicEDKey" >&2
fi

TEMPLATE="${REPO_ROOT}/packaging/macos/Info.plist.in"
ICON="${REPO_ROOT}/packaging/macos/AppIcon.icns"
PRIVACY="${REPO_ROOT}/packaging/macos/PrivacyInfo.xcprivacy"

for required in "${TEMPLATE}" "${ICON}" "${PRIVACY}" "${ENTITLEMENTS}"; do
    if [[ ! -f "${required}" ]]; then
        echo "error: missing required packaging file: ${required}" >&2
        exit 1
    fi
done

# ------------------------------------------------------------------
# Architecture / target selection
# ------------------------------------------------------------------
HOST_TRIPLE="$("${CARGO}" -vV 2>/dev/null | awk '/^host: /{print $2}' || true)"
if [[ -z "${HOST_TRIPLE}" ]]; then
    HOST_TRIPLE="$(rustc -vV | awk '/^host: /{print $2}')"
fi

rustup_target_installed() {
    local target="$1"
    if ! command -v rustup >/dev/null 2>&1; then
        return 0
    fi
    local installed
    installed="$(rustup target list --installed 2>/dev/null || true)"
    printf '%s\n' "${installed}" | grep -Fx "${target}" >/dev/null
}

TARGETS=()
if [[ "${HOST_ONLY}" -eq 1 ]]; then
    TARGETS+=("${HOST_TRIPLE}")
else
    for target in aarch64-apple-darwin x86_64-apple-darwin; do
        if rustup_target_installed "${target}"; then
            TARGETS+=("${target}")
        else
            echo "warning: Rust target ${target} not installed — skipping that slice" >&2
            echo "         (install with: rustup target add ${target})" >&2
        fi
    done
    if [[ ${#TARGETS[@]} -eq 0 ]]; then
        echo "warning: no universal targets installed; falling back to host ${HOST_TRIPLE}" >&2
        TARGETS+=("${HOST_TRIPLE}")
    fi
fi

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
if [[ "${TARGET_DIR}" != /* ]]; then
    TARGET_DIR="${REPO_ROOT}/${TARGET_DIR}"
fi

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${REPO_ROOT}" log -1 --format=%ct 2>/dev/null || echo 0)}"
export ZERO_AR_DATE=1
export TZ=UTC
export LC_ALL=C
export CARGO_INCREMENTAL=0
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

# Reproducible-build flags: strip checkout/user paths from embedded paths.
RUSTFLAGS="${RUSTFLAGS:-}"
RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }--remap-path-prefix=${REPO_ROOT}=/limnium --remap-path-prefix=${HOME}/.cargo=/cargo"
export RUSTFLAGS

# ------------------------------------------------------------------
# Build
# ------------------------------------------------------------------
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    for target in "${TARGETS[@]}"; do
        echo "=== Building ${target} (release, locked) ==="
        "${CARGO}" build --release --locked --manifest-path "${REPO_ROOT}/Cargo.toml" \
            --target "${target}" -p limnium-app -p limnium-cli --bins
    done
fi

# Map package binary name -> path under Contents/.
BINARY_PAIRS=(
    "limnium-app:MacOS/Limnium"
    "limnium:Helpers/limnium"
    "limniumd:Helpers/limniumd"
)

# ------------------------------------------------------------------
# Assemble bundle
# ------------------------------------------------------------------
mkdir -p "${OUTPUT_DIR}"
APP="${OUTPUT_DIR}/Limnium.app"
if [[ -e "${APP}" ]]; then
    rm -rf "${APP}"
fi
mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Helpers" "${APP}/Contents/Resources"

for pair in "${BINARY_PAIRS[@]}"; do
    build_name="${pair%%:*}"
    bundle_name="${pair##*:}"
    slices=()
    for target in "${TARGETS[@]}"; do
        slice="${TARGET_DIR}/${target}/release/${build_name}"
        if [[ ! -f "${slice}" ]]; then
            echo "error: missing build artifact ${slice}" >&2
            exit 1
        fi
        slices+=("${slice}")
    done
    dest="${APP}/Contents/${bundle_name}"
    if [[ ${#slices[@]} -gt 1 ]]; then
        lipo -create -output "${dest}" "${slices[@]}"
    else
        cp "${slices[0]}" "${dest}"
    fi
    chmod 0755 "${dest}"
done

if [[ ${#TARGETS[@]} -lt 2 ]]; then
    echo "warning: single-architecture bundle (${TARGETS[*]}); not a universal binary" >&2
fi
for rel in MacOS/Limnium Helpers/limnium Helpers/limniumd; do
    echo "  $(lipo -archs "${APP}/Contents/${rel}")  ${rel}"
done

# Resources.
cp "${ICON}" "${APP}/Contents/Resources/AppIcon.icns"
cp "${PRIVACY}" "${APP}/Contents/Resources/PrivacyInfo.xcprivacy"

# Info.plist from template.
python3 - "${TEMPLATE}" "${APP}/Contents/Info.plist" \
    "@MARKETING_VERSION@" "${VERSION}" \
    "@BUILD_NUMBER@" "${BUILD_NUMBER}" \
    "@SPARKLE_PUBLIC_ED_KEY@" "${SPARKLE_PUBLIC_ED_KEY}" <<'PY'
import sys

template, dest = sys.argv[1], sys.argv[2]
pairs = list(zip(sys.argv[3::2], sys.argv[4::2]))
with open(template, encoding="utf-8") as fh:
    text = fh.read()
for old, new in pairs:
    text = text.replace(old, new)
leftover = [token for token in ("@MARKETING_VERSION@", "@BUILD_NUMBER@", "@SPARKLE_PUBLIC_ED_KEY@") if token in text]
if leftover:
    sys.exit("error: unsubstituted Info.plist token(s): " + ", ".join(leftover))
with open(dest, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
plutil -lint "${APP}/Contents/Info.plist" >/dev/null

# Optional Sparkle.framework embedding.
if [[ -z "${SPARKLE_FRAMEWORK}" && -d "${REPO_ROOT}/packaging/macos/Sparkle.framework" ]]; then
    SPARKLE_FRAMEWORK="${REPO_ROOT}/packaging/macos/Sparkle.framework"
fi
if [[ -n "${SPARKLE_FRAMEWORK}" ]]; then
    if [[ ! -d "${SPARKLE_FRAMEWORK}" ]]; then
        echo "error: --sparkle-framework is not a directory: ${SPARKLE_FRAMEWORK}" >&2
        exit 1
    fi
    mkdir -p "${APP}/Contents/Frameworks"
    ditto "${SPARKLE_FRAMEWORK}" "${APP}/Contents/Frameworks/Sparkle.framework"
    echo "embedded Sparkle.framework from ${SPARKLE_FRAMEWORK}"
fi

# ------------------------------------------------------------------
# Codesign (Developer ID + Hardened Runtime, ad-hoc, or unsigned)
# ------------------------------------------------------------------
sign_app_bundle() {
    local app="$1"
    local entitlements="$2"
    shift 2
    local sign_cmd=("$@")

    # Embedded frameworks / XPC services / helper apps: inside-out.
    local frameworks="${app}/Contents/Frameworks"
    if [[ -d "${frameworks}" ]]; then
        while IFS= read -r nested; do
            [[ -n "${nested}" ]] || continue
            "${sign_cmd[@]}" "${nested}"
        done < <(find "${frameworks}" -depth \
            \( -name '*.app' -o -name '*.xpc' -o -name '*.framework' -o -name '*.dylib' \) -print)
    fi

    # Helpers and the main executable carry the explicit entitlements.
    for rel in Helpers/limnium Helpers/limniumd MacOS/Limnium; do
        "${sign_cmd[@]}" --entitlements "${entitlements}" "${app}/Contents/${rel}"
    done

    # The bundle seal covers Info.plist and Resources.
    "${sign_cmd[@]}" --entitlements "${entitlements}" "${app}"
}

if [[ "${UNSIGNED}" -eq 1 ]]; then
    echo "warning: --unsigned set — Limnium.app will not be signed" >&2
elif [[ -n "${SIGN_IDENTITY}" ]]; then
    identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
    if ! printf '%s\n' "${identities}" | grep -F "${SIGN_IDENTITY}" >/dev/null; then
        echo "error: signing identity not found in keychain: ${SIGN_IDENTITY}" >&2
        exit 1
    fi
    echo "=== Codesigning with '${SIGN_IDENTITY}' (Hardened Runtime) ==="
    SIGN_CMD=(codesign --force --options runtime --timestamp --sign "${SIGN_IDENTITY}")
    sign_app_bundle "${APP}" "${ENTITLEMENTS}" "${SIGN_CMD[@]}"
else
    echo "=== Ad-hoc codesigning (Hardened Runtime; no Developer ID identity) ==="
    SIGN_CMD=(codesign --force --options runtime --sign -)
    sign_app_bundle "${APP}" "${ENTITLEMENTS}" "${SIGN_CMD[@]}"
fi

# Deterministic timestamps across the bundle (applied after signing so the
# signed artifact carries SOURCE_DATE_EPOCH mtimes).
STAMP="$(date -u -r "${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S' 2>/dev/null || true)"
if [[ -n "${STAMP}" ]]; then
    find "${APP}" -exec touch -h -t "${STAMP}" {} +
fi

if [[ "${UNSIGNED}" -eq 0 ]]; then
    codesign --verify --deep --strict --verbose=2 "${APP}"
fi

if [[ "${RUN_SELF_TEST}" -eq 1 ]]; then
    echo "=== Limnium --self-test ==="
    "${APP}/Contents/MacOS/Limnium" --self-test
fi

echo "Packaged: ${APP}"
echo "  version: ${VERSION} (build ${BUILD_NUMBER})"
echo "  architectures: $(lipo -archs "${APP}/Contents/MacOS/Limnium")"
