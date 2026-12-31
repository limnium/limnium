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
#   Contents/Frameworks/Sparkle.framework       Sparkle 2 auto-updater (embedded by default)
#   Contents/Frameworks/LimniumSparkle.dylib    Sparkle shim compiled from
#                                               packaging/macos/sparkle/LimniumSparkle.m
#   Contents/Frameworks/LimniumNotify.dylib     native notification shim compiled from
#                                               packaging/macos/notify/LimniumNotify.m
#   Contents/Frameworks/LimniumStatus.dylib     menu-bar extra shim compiled from
#                                               packaging/macos/status/LimniumStatus.m
#   Contents/Frameworks/LimniumQuickLook.dylib  Quick Look preview shim compiled from
#                                               packaging/macos/quicklook/LimniumQuickLook.m
#   Contents/Frameworks/LimniumTrash.dylib      native Trash shim compiled from
#                                               packaging/macos/trash/LimniumTrash.m
#   Contents/Frameworks/LimniumKeychain.dylib   OS keychain shim compiled from
#                                               packaging/macos/keychain/LimniumKeychain.m
#   Contents/Frameworks/LimniumEnclave.dylib    Secure Enclave custody shim
#                                               compiled from packaging/macos/enclave/LimniumEnclave.swift
#   Contents/Frameworks/LimniumPrivilege.dylib  Authorization Services shim compiled from
#                                               packaging/macos/privilege/LimniumPrivilege.m
#   Contents/Frameworks/LimniumFileProviderDomain.dylib
#                                               File Provider domain registration shim
#                                               (NSFileProviderManager addDomain/removeDomain/
#                                               getDomains) compiled from
#                                               packaging/macos/fileprovider/LimniumFileProviderDomain.m
#   Contents/PlugIns/LimniumFileProvider.appex  read-only Finder File Provider
#                                               extension (NSFileProviderReplicatedExtension)
#                                               compiled from
#                                               packaging/macos/fileprovider/*.m
#   Contents/PlugIns/LimniumSpotlight.appex     read-only Spotlight import
#                                               extension (CSImportExtension)
#                                               compiled from
#                                               packaging/macos/spotlight/*.m
#
# Sparkle 2 is fetched from its pinned GitHub release, verified against a
# checked-in SHA-256, and cached in $SPARKLE_CACHE_DIR (default
# <repo>/build/sparkle) by scripts/fetch-sparkle.sh. Pass
# --sparkle-framework DIR to use a local framework instead, or --no-sparkle
# to skip embedding (Check for Updates then opens the releases page).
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
#   --sparkle-framework DIR   Sparkle.framework to embed (default: $SPARKLE_FRAMEWORK,
#                             packaging/macos/Sparkle.framework when present, else
#                             fetched/cached via scripts/fetch-sparkle.sh)
#   --no-sparkle              Do not embed Sparkle.framework or the shim
#   --require-sparkle         Fail if Sparkle.framework cannot be embedded
#   --no-self-test            Skip the `Limnium --self-test` smoke at the end
#   -h, --help                Show this help
#
# Environment:
#   SIGNING_IDENTITY, SPARKLE_PUBLIC_ED_KEY, SPARKLE_FRAMEWORK,
#   SPARKLE_VERSION (default 2.11.0), SPARKLE_CACHE_DIR, SPARKLE_TARBALL_FILE,
#   SPARKLE_TARBALL_SHA256, XCODE_BIN (default xcrun),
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
SPARKLE_DISABLE=0
SPARKLE_REQUIRE=0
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
        --no-sparkle) SPARKLE_DISABLE=1; shift ;;
        --require-sparkle) SPARKLE_REQUIRE=1; shift ;;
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
FILEPROVIDER_DIR="${REPO_ROOT}/packaging/macos/fileprovider"
FILEPROVIDER_PLIST_TEMPLATE="${FILEPROVIDER_DIR}/Info.plist.in"
FILEPROVIDER_ENTITLEMENTS="${FILEPROVIDER_DIR}/LimniumFileProvider.entitlements"
FILEPROVIDER_SOURCES=(
    "${FILEPROVIDER_DIR}/LimniumFileProviderExtension.m"
    "${FILEPROVIDER_DIR}/LimniumFileProviderIPC.m"
    "${FILEPROVIDER_DIR}/LimniumFileProviderItem.m"
)
FILE_PROVIDER_DOMAIN_SHIM="${FILEPROVIDER_DIR}/LimniumFileProviderDomain.m"
SPOTLIGHT_DIR="${REPO_ROOT}/packaging/macos/spotlight"
SPOTLIGHT_PLIST_TEMPLATE="${SPOTLIGHT_DIR}/Info.plist.in"
SPOTLIGHT_ENTITLEMENTS="${SPOTLIGHT_DIR}/LimniumSpotlight.entitlements"
SPOTLIGHT_SOURCES=(
    "${SPOTLIGHT_DIR}/LimniumSpotlightImportExtension.m"
    "${FILEPROVIDER_DIR}/LimniumFileProviderIPC.m"
)

for required in "${TEMPLATE}" "${ICON}" "${PRIVACY}" "${ENTITLEMENTS}" \
    "${FILEPROVIDER_PLIST_TEMPLATE}" "${FILEPROVIDER_ENTITLEMENTS}" \
    "${FILEPROVIDER_SOURCES[@]}" "${FILE_PROVIDER_DOMAIN_SHIM}" \
    "${SPOTLIGHT_PLIST_TEMPLATE}" "${SPOTLIGHT_ENTITLEMENTS}" \
    "${SPOTLIGHT_SOURCES[@]}"; do
    if [[ ! -f "${required}" ]]; then
        echo "error: missing required packaging file: ${required}" >&2
        exit 1
    fi
done

# ------------------------------------------------------------------
# Sparkle 2 runtime resolution (before the heavy cargo build, so a
# required-but-unreachable Sparkle fails fast)
# ------------------------------------------------------------------
if [[ "${SPARKLE_DISABLE}" -eq 1 && "${SPARKLE_REQUIRE}" -eq 1 ]]; then
    echo "error: --no-sparkle conflicts with --require-sparkle" >&2
    exit 2
fi
if [[ "${SPARKLE_DISABLE}" -eq 1 ]]; then
    if [[ -n "${SPARKLE_FRAMEWORK}" ]]; then
        echo "note: --no-sparkle set — ignoring SPARKLE_FRAMEWORK/--sparkle-framework" >&2
    fi
    SPARKLE_FRAMEWORK=""
else
    if [[ -n "${SPARKLE_FRAMEWORK}" ]]; then
        if [[ ! -d "${SPARKLE_FRAMEWORK}" ]]; then
            echo "error: --sparkle-framework is not a directory: ${SPARKLE_FRAMEWORK}" >&2
            exit 1
        fi
        SPARKLE_FRAMEWORK="$(cd "${SPARKLE_FRAMEWORK}" && pwd)"
    elif [[ -d "${REPO_ROOT}/packaging/macos/Sparkle.framework" ]]; then
        SPARKLE_FRAMEWORK="${REPO_ROOT}/packaging/macos/Sparkle.framework"
        echo "using local Sparkle.framework at packaging/macos/Sparkle.framework" >&2
    else
        SPARKLE_DIST=""
        if ! SPARKLE_DIST="$("${SCRIPT_DIR}/fetch-sparkle.sh" --dist)"; then
            SPARKLE_DIST=""
        fi
        if [[ -n "${SPARKLE_DIST}" && -d "${SPARKLE_DIST}/Sparkle.framework" ]]; then
            SPARKLE_FRAMEWORK="${SPARKLE_DIST}/Sparkle.framework"
        fi
    fi
    if [[ -z "${SPARKLE_FRAMEWORK}" ]]; then
        if [[ "${SPARKLE_REQUIRE}" -eq 1 ]]; then
            echo "error: Sparkle.framework is required (--require-sparkle) but could not be resolved" >&2
            exit 1
        fi
        echo "warning: Sparkle.framework unavailable — building without Sparkle; Check for Updates will open the releases page" >&2
    elif [[ ! -d "${SPARKLE_FRAMEWORK}" ]]; then
        echo "error: Sparkle.framework directory not found: ${SPARKLE_FRAMEWORK}" >&2
        exit 1
    fi
fi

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

# Architecture flags shared by the Objective-C shims (host-only -> one
# -arch; universal -> both slices when the Rust targets are available).
SHIM_ARCH_FLAGS=()
SHIM_ARCH_SEEN=" "
for target in "${TARGETS[@]}"; do
    case "${target}" in
        aarch64-apple-darwin) shim_arch="arm64" ;;
        x86_64-apple-darwin) shim_arch="x86_64" ;;
        *) shim_arch="$(uname -m)" ;;
    esac
    if [[ "${SHIM_ARCH_SEEN}" != *" ${shim_arch} "* ]]; then
        SHIM_ARCH_FLAGS+=(-arch "${shim_arch}")
        SHIM_ARCH_SEEN="${SHIM_ARCH_SEEN}${shim_arch} "
    fi
done
if [[ ${#SHIM_ARCH_FLAGS[@]} -eq 0 ]]; then
    SHIM_ARCH_FLAGS+=(-arch "$(uname -m)")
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

# Compile the Objective-C Sparkle shim and embed it next to the framework.
# The Rust app loads it at runtime with dlopen() (see
# limnium-app/src/updater/sparkle.rs), so the cargo build has no link-time
# dependency on Sparkle and dev builds keep working without it.
build_sparkle_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/sparkle/LimniumSparkle.m"
    local dest="${app}/Contents/Frameworks/LimniumSparkle.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing Sparkle shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the Sparkle shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    echo "=== Compiling Sparkle shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -F "${app}/Contents/Frameworks" -framework Sparkle \
        -framework Foundation \
        -install_name "@rpath/LimniumSparkle.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumSparkle.dylib"
}

# Compile the native notification shim and embed it in Contents/Frameworks.
# The Rust app loads it at runtime with dlopen() (limnium-app/src/notify.rs),
# so the cargo build has no link-time dependency on UserNotifications and dev
# builds keep working without it.
build_notify_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/notify/LimniumNotify.m"
    local dest="${app}/Contents/Frameworks/LimniumNotify.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing notification shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the notification shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling notification shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework UserNotifications \
        -install_name "@rpath/LimniumNotify.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumNotify.dylib"
}

build_notify_shim "${APP}"

# Compile the macOS menu-bar extra (NSStatusItem) shim and embed it in
# Contents/Frameworks. The Rust app loads it at runtime with dlopen()
# (limnium-app/src/statusbar.rs), so the cargo build has no link-time
# dependency on AppKit and dev builds keep working without it.
build_status_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/status/LimniumStatus.m"
    local dest="${app}/Contents/Frameworks/LimniumStatus.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing status shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the status shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling menu-bar status shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework AppKit \
        -install_name "@rpath/LimniumStatus.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumStatus.dylib"
}

build_status_shim "${APP}"

# Compile the Quick Look preview shim (QLPreviewView in an NSPanel) and embed
# it in Contents/Frameworks. Loaded at runtime with dlopen() by
# limnium-app/src/quicklook.rs; dev builds keep working without it.
build_quicklook_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/quicklook/LimniumQuickLook.m"
    local dest="${app}/Contents/Frameworks/LimniumQuickLook.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing Quick Look shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the Quick Look shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling Quick Look shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework AppKit -framework QuickLookUI \
        -install_name "@rpath/LimniumQuickLook.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumQuickLook.dylib"
}

build_quicklook_shim "${APP}"

# Compile the native Trash shim (NSFileManager trashItemAtURL:) and embed it
# in Contents/Frameworks. Loaded at runtime with dlopen() by
# limnium-core/src/trash.rs (bundled limnium/limniumd helpers); missing shims
# fall back to the legacy rename-into-Trash path.
build_trash_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/trash/LimniumTrash.m"
    local dest="${app}/Contents/Frameworks/LimniumTrash.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing Trash shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the Trash shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling native Trash shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation \
        -install_name "@rpath/LimniumTrash.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumTrash.dylib"
}

build_trash_shim "${APP}"

# Compile the OS keychain shim (Security.framework generic passwords) and
# embed it in Contents/Frameworks. Loaded at runtime with dlopen() by
# limnium-core/src/credentials.rs for the bundled limnium/limniumd helpers and
# the app; a missing shim reports an explicit keychain-unavailable error.
build_keychain_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/keychain/LimniumKeychain.m"
    local dest="${app}/Contents/Frameworks/LimniumKeychain.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing keychain shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the keychain shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling keychain shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework Security \
        -install_name "@rpath/LimniumKeychain.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumKeychain.dylib"
}

build_keychain_shim "${APP}"

# Compile the Secure Enclave custody shim (CryptoKit SecureEnclave.P256)
# and embed it in Contents/Frameworks. Loaded at runtime with dlopen() by
# limnium-core/src/keycustody/macos.rs (#204); a missing shim reports an
# explicit Secure-Enclave-unavailable error and leaves software custody
# working unchanged. Built per-arch and lipo'd for universal releases.
build_enclave_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/enclave/LimniumEnclave.swift"
    local dest="${app}/Contents/Frameworks/LimniumEnclave.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing Secure Enclave shim source: ${src}" >&2
        exit 1
    fi
    local swiftc="${SWIFTC:-/usr/bin/swiftc}"
    if [[ ! -x "${swiftc}" ]]; then
        swiftc="$("${XCODE_BIN:-xcrun}" --find swiftc 2>/dev/null || true)"
    fi
    if [[ -z "${swiftc}" || ! -x "${swiftc}" ]]; then
        echo "error: swiftc is required to compile the Secure Enclave shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    local archs=()
    local prev=""
    local flag
    for flag in "${SHIM_ARCH_FLAGS[@]}"; do
        if [[ "${prev}" == "-arch" ]]; then
            archs+=("${flag}")
        fi
        prev="${flag}"
    done
    if [[ ${#archs[@]} -eq 0 ]]; then
        archs+=("$(uname -m)")
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling Secure Enclave shim (${SHIM_ARCH_FLAGS[*]}) ==="
    local tmpdir
    tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/limnium-enclave.XXXXXX")"
    local slices=()
    local arch
    for arch in "${archs[@]}"; do
        local slice="${tmpdir}/LimniumEnclave-${arch}.dylib"
        "${swiftc}" -emit-library -O -module-name LimniumEnclave \
            -target "${arch}-apple-macos${MACOSX_DEPLOYMENT_TARGET}" \
            -Xlinker -install_name -Xlinker "@rpath/LimniumEnclave.dylib" \
            -o "${slice}" "${src}" \
            -framework CryptoKit -framework Security -framework Foundation
        slices+=("${slice}")
    done
    if [[ ${#slices[@]} -gt 1 ]]; then
        lipo -create "${slices[@]}" -output "${dest}"
    else
        cp "${slices[0]}" "${dest}"
    fi
    rm -rf "${tmpdir}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumEnclave.dylib"
}

build_enclave_shim "${APP}"

# Compile the Authorization Services shim used by the opt-in privileged
# ("Scan as administrator…") space scan and embed it in Contents/Frameworks.
# Loaded at runtime with dlopen() by limnium-app/src/privilege.rs; dev builds
# keep working without it (the elevated scan action is unavailable).
build_privilege_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${REPO_ROOT}/packaging/macos/privilege/LimniumPrivilege.m"
    local dest="${app}/Contents/Frameworks/LimniumPrivilege.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing privilege shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the privilege shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling privilege shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework Security \
        -install_name "@rpath/LimniumPrivilege.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumPrivilege.dylib"
}

build_privilege_shim "${APP}"

# Compile the File Provider domain registration shim (NSFileProviderManager
# addDomain/removeDomain/getDomains) and embed it in Contents/Frameworks.
# Loaded at runtime with dlopen() by limnium-app/src/file_provider_domain.rs;
# dev builds keep working without it (Settings → Finder integration reports
# unavailable).
build_file_provider_domain_shim() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src="${FILE_PROVIDER_DOMAIN_SHIM}"
    local dest="${app}/Contents/Frameworks/LimniumFileProviderDomain.dylib"
    if [[ ! -f "${src}" ]]; then
        echo "error: missing File Provider domain shim source: ${src}" >&2
        exit 1
    fi
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the File Provider domain shim (${src}); install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${app}/Contents/Frameworks"
    echo "=== Compiling File Provider domain shim (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -dynamiclib -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework FileProvider \
        -install_name "@rpath/LimniumFileProviderDomain.dylib" \
        "-Wl,-rpath,@loader_path" \
        "-Wl,-rpath,@executable_path/../Frameworks" \
        -o "${dest}" "${src}"
    chmod 0755 "${dest}"
    echo "  $(lipo -archs "${dest}")  Frameworks/LimniumFileProviderDomain.dylib"
}

build_file_provider_domain_shim "${APP}"

# Compile the read-only Finder File Provider extension
# (NSFileProviderReplicatedExtension) as a non-UI appex under
# Contents/PlugIns. No Xcode project is needed: clang links the
# Objective-C sources directly with Foundation + FileProvider and
# NSExtensionMain from Foundation as the entry point. The extension talks
# to limniumd over <vault>/limniumd.sock and never exposes mutations.
build_file_provider_extension() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src_dir="${REPO_ROOT}/packaging/macos/fileprovider"
    local appex="${app}/Contents/PlugIns/LimniumFileProvider.appex"
    local appex_bin="${appex}/Contents/MacOS/LimniumFileProvider"
    local appex_plist="${appex}/Contents/Info.plist"
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the File Provider extension; install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${appex}/Contents/MacOS" "${appex}/Contents/Resources"
    echo "=== Compiling File Provider extension (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework FileProvider -framework UniformTypeIdentifiers \
        -e _NSExtensionMain \
        -o "${appex_bin}" \
        "${src_dir}/LimniumFileProviderExtension.m" \
        "${src_dir}/LimniumFileProviderIPC.m" \
        "${src_dir}/LimniumFileProviderItem.m"
    chmod 0755 "${appex_bin}"
    python3 - "${src_dir}/Info.plist.in" "${appex_plist}" \
        "@MARKETING_VERSION@" "${VERSION}" \
        "@BUILD_NUMBER@" "${BUILD_NUMBER}" <<'PY'
import sys

template, dest = sys.argv[1], sys.argv[2]
pairs = list(zip(sys.argv[3::2], sys.argv[4::2]))
with open(template, encoding="utf-8") as fh:
    text = fh.read()
for old, new in pairs:
    text = text.replace(old, new)
leftover = [token for token in ("@MARKETING_VERSION@", "@BUILD_NUMBER@") if token in text]
if leftover:
    sys.exit("error: unsubstituted File Provider Info.plist token(s): " + ", ".join(leftover))
with open(dest, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
    plutil -lint "${appex_plist}" >/dev/null
    echo "  $(lipo -archs "${appex_bin}")  PlugIns/LimniumFileProvider.appex/Contents/MacOS/LimniumFileProvider"
}

build_file_provider_extension "${APP}"

# Compile the read-only Spotlight import extension (CSImportExtension) as a
# non-UI appex under Contents/PlugIns. No Xcode project is needed: clang
# links the Objective-C sources directly with Foundation + CoreSpotlight and
# NSExtensionMain from Foundation as the entry point. The extension reads
# the vault's catalog.json (metadata only — never slab files or payload
# bytes) and optionally asks limniumd for a snapshot's path listing over
# <vault>/limniumd.sock with a short timeout.
build_spotlight_extension() {
    local app="$1"
    app="$(cd "${app}" && pwd)"
    local src_dir="${REPO_ROOT}/packaging/macos/spotlight"
    local appex="${app}/Contents/PlugIns/LimniumSpotlight.appex"
    local appex_bin="${appex}/Contents/MacOS/LimniumSpotlight"
    local appex_plist="${appex}/Contents/Info.plist"
    if ! command -v "${XCODE_BIN:-xcrun}" >/dev/null 2>&1; then
        echo "error: ${XCODE_BIN:-xcrun} is required to compile the Spotlight import extension; install the Xcode command line tools" >&2
        exit 1
    fi
    mkdir -p "${appex}/Contents/MacOS" "${appex}/Contents/Resources"
    echo "=== Compiling Spotlight import extension (${SHIM_ARCH_FLAGS[*]}) ==="
    "${XCODE_BIN:-xcrun}" --sdk macosx clang -fobjc-arc -Wall \
        "${SHIM_ARCH_FLAGS[@]}" \
        -mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}" \
        -framework Foundation -framework CoreSpotlight -framework UniformTypeIdentifiers \
        -e _NSExtensionMain \
        -o "${appex_bin}" \
        "${src_dir}/LimniumSpotlightImportExtension.m" \
        "${FILEPROVIDER_DIR}/LimniumFileProviderIPC.m"
    chmod 0755 "${appex_bin}"
    python3 - "${src_dir}/Info.plist.in" "${appex_plist}" \
        "@MARKETING_VERSION@" "${VERSION}" \
        "@BUILD_NUMBER@" "${BUILD_NUMBER}" <<'PY'
import sys

template, dest = sys.argv[1], sys.argv[2]
pairs = list(zip(sys.argv[3::2], sys.argv[4::2]))
with open(template, encoding="utf-8") as fh:
    text = fh.read()
for old, new in pairs:
    text = text.replace(old, new)
leftover = [token for token in ("@MARKETING_VERSION@", "@BUILD_NUMBER@") if token in text]
if leftover:
    sys.exit("error: unsubstituted Spotlight Info.plist token(s): " + ", ".join(leftover))
with open(dest, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
    plutil -lint "${appex_plist}" >/dev/null
    echo "  $(lipo -archs "${appex_bin}")  PlugIns/LimniumSpotlight.appex/Contents/MacOS/LimniumSpotlight"
}

build_spotlight_extension "${APP}"

# Sparkle 2 framework + shim (resolved above).
if [[ -n "${SPARKLE_FRAMEWORK}" ]]; then
    mkdir -p "${APP}/Contents/Frameworks"
    ditto "${SPARKLE_FRAMEWORK}" "${APP}/Contents/Frameworks/Sparkle.framework"
    echo "embedded Sparkle.framework from ${SPARKLE_FRAMEWORK}"
    build_sparkle_shim "${APP}"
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
        # 1) Every standalone Mach-O file: dylibs (including the Sparkle
        #    shim), loose helper executables (Sparkle's Autoupdate), and
        #    binaries nested in XPC services/Updater.app/Sparkle.framework.
        while IFS= read -r -d '' macho; do
            "${sign_cmd[@]}" "${macho}"
        done < <(find "${frameworks}" -type f -print0 | while IFS= read -r -d '' file; do
            if file -b "${file}" 2>/dev/null | grep -q 'Mach-O'; then
                printf '%s\0' "${file}"
            fi
        done)
        # 2) Nested bundles, deepest first (XPC services, Updater.app, then
        #    the framework bundle itself) so each seal covers signed inner code.
        while IFS= read -r -d '' nested; do
            [[ -n "${nested}" ]] || continue
            "${sign_cmd[@]}" "${nested}"
        done < <(find "${frameworks}" -depth -type d \
            \( -name '*.xpc' -o -name '*.app' -o -name '*.framework' \) -print0)
    fi

    # 3) Embedded app extensions (PlugIns): sign each appex bundle with its
    #    own entitlements so its seal covers the nested executable and
    #    Info.plist before the containing app is sealed.
    local plugins="${app}/Contents/PlugIns"
    if [[ -d "${plugins}" ]]; then
        local appex
        while IFS= read -r -d '' appex; do
            [[ -n "${appex}" ]] || continue
            if [[ -f "${FILEPROVIDER_ENTITLEMENTS}" && "${appex}" == *"/LimniumFileProvider.appex" ]]; then
                "${sign_cmd[@]}" --entitlements "${FILEPROVIDER_ENTITLEMENTS}" "${appex}"
            elif [[ -f "${SPOTLIGHT_ENTITLEMENTS}" && "${appex}" == *"/LimniumSpotlight.appex" ]]; then
                "${sign_cmd[@]}" --entitlements "${SPOTLIGHT_ENTITLEMENTS}" "${appex}"
            else
                "${sign_cmd[@]}" "${appex}"
            fi
        done < <(find "${plugins}" -depth -type d -name '*.appex' -print0)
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
    SIGN_ENTITLEMENTS="${ENTITLEMENTS}"
    if [[ -n "${SPARKLE_FRAMEWORK}" || -f "${APP}/Contents/Frameworks/LimniumNotify.dylib" || -f "${APP}/Contents/Frameworks/LimniumStatus.dylib" || -f "${APP}/Contents/Frameworks/LimniumQuickLook.dylib" || -f "${APP}/Contents/Frameworks/LimniumTrash.dylib" || -f "${APP}/Contents/Frameworks/LimniumKeychain.dylib" || -f "${APP}/Contents/Frameworks/LimniumPrivilege.dylib" || -f "${APP}/Contents/Frameworks/LimniumFileProviderDomain.dylib" ]]; then
        # Ad-hoc signatures carry no Team ID, so dyld's library validation
        # rejects loading the in-bundle shims/framework into the hardened
        # process ("mapping process and mapped file have different Team
        # IDs"). Add disable-library-validation for this local ad-hoc build
        # only; Developer ID builds (same Team ID on every slice) keep the
        # strict entitlements.
        ADHOC_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/limnium-adhoc-entitlements.XXXXXX.plist")"
        cp "${ENTITLEMENTS}" "${ADHOC_ENTITLEMENTS}"
        if ! /usr/libexec/PlistBuddy -c "Add :com.apple.security.cs.disable-library-validation bool true" "${ADHOC_ENTITLEMENTS}" >/dev/null 2>&1; then
            /usr/libexec/PlistBuddy -c "Set :com.apple.security.cs.disable-library-validation true" "${ADHOC_ENTITLEMENTS}" >/dev/null
        fi
        trap 'rm -f "${ADHOC_ENTITLEMENTS}"' EXIT
        SIGN_ENTITLEMENTS="${ADHOC_ENTITLEMENTS}"
    fi
    SIGN_CMD=(codesign --force --options runtime --sign -)
    sign_app_bundle "${APP}" "${SIGN_ENTITLEMENTS}" "${SIGN_CMD[@]}"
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
