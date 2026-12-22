#!/usr/bin/env bash
# scripts/release-macos.sh
#
# Build, sign, notarize, staple, and package a Developer ID release of
# Limnium for direct distribution (macOS 14+, universal).
#
# Environment variables (all optional for local unsigned / ad-hoc runs):
#   RELEASE_TAG            Tag being released, e.g. v0.1.0 (must match the
#                          workspace version in Cargo.toml, optionally with a
#                          pre-release suffix). Falls back to $GITHUB_REF_NAME
#                          or the workspace version.
#   DEVELOPMENT_TEAM       Apple Developer Team ID (used to pick the identity).
#   SIGNING_IDENTITY       "Developer ID Application: ..."; default
#                          "Developer ID Application".
#   ASC_API_KEY_P8         Path to App Store Connect API .p8 key file.
#   ASC_API_KEY_ID         App Store Connect API key ID.
#   ASC_ISSUER_ID          App Store Connect issuer ID.
#   CREATE_DMG             Path to create-dmg (default: create-dmg on PATH);
#                          falls back to hdiutil when absent.
#   REQUIRE_SIGNING        Set to 1 to fail (instead of warning + ad-hoc) when
#                          the signing identity is missing.
#   SPARKLE_PUBLIC_ED_KEY  SUPublicEDKey embedded in Info.plist (placeholder
#                          when unset).
#   SPARKLE_VERSION        Sparkle 2 release to fetch/embed (default: 2.11.0).
#   SPARKLE_CACHE_DIR      Sparkle download cache (default: <repo>/build/sparkle).
#   SPARKLE_FRAMEWORK      Use this local Sparkle.framework instead of fetching.
#   SPARKLE_ALLOW_MISSING  Set to 1 to allow packaging without Sparkle (default:
#                          Sparkle is required for release builds).
#
# Flags:
#   --dry-run              Print the full planned artifact set and exit 0
#                          without building, touching secrets, or writing files.
#   --output DIR           Directory for DMG + SHA256SUMS (default: <repo>/dist).
#   --build-dir DIR        Directory for Limnium.app (default: <repo>/build/macos).
#   --host-only            Build only the host architecture (local testing;
#                          skips the universal preflight requirement).
#   --ad-hoc               Force ad-hoc signing even if a Developer ID
#                          identity exists in the keychain (CI dry-runs).
#   -h, --help             Show this help.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

DRY_RUN=0
AD_HOC=0
OUTPUT_DIR="${OUTPUT_DIR:-${REPO_ROOT}/dist}"
BUILD_DIR="${BUILD_DIR:-${REPO_ROOT}/build/macos}"
HOST_ONLY=0
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.0}"
SPARKLE_ALLOW_MISSING="${SPARKLE_ALLOW_MISSING:-0}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --ad-hoc) AD_HOC=1; shift ;;
        --output)
            [[ $# -ge 2 ]] || { echo "error: --output needs a value" >&2; exit 2; }
            OUTPUT_DIR="$2"; shift 2 ;;
        --build-dir)
            [[ $# -ge 2 ]] || { echo "error: --build-dir needs a value" >&2; exit 2; }
            BUILD_DIR="$2"; shift 2 ;;
        --host-only) HOST_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: release-macos.sh must run on macOS" >&2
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

WS_VERSION="$(workspace_version)"
TAG_INPUT="${RELEASE_TAG:-${GITHUB_REF_NAME:-}}"
case "${TAG_INPUT}" in
    */merge) TAG_INPUT="" ;;
esac

if [[ -n "${TAG_INPUT}" ]]; then
    if ! [[ "${TAG_INPUT}" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$ ]]; then
        echo "error: '${TAG_INPUT}' is not a release tag (expected vX.Y.Z)" >&2
        exit 1
    fi
    TAG="v${TAG_INPUT#v}"
    VERSION="${TAG#v}"
    if [[ "${VERSION}" != "${WS_VERSION}" ]] \
        && [[ "${VERSION}" != "${WS_VERSION}-"* ]] \
        && [[ "${VERSION}" != "${WS_VERSION}+"* ]]; then
        echo "error: version mismatch: workspace Cargo.toml is ${WS_VERSION}, release tag is ${TAG}" >&2
        echo "       Version numbers are owner-gated — bump Cargo.toml on a PR before tagging." >&2
        exit 1
    fi
else
    VERSION="${WS_VERSION}"
    TAG="v${VERSION}"
fi

# ------------------------------------------------------------------
# Signing / notarization capability detection (never reads secrets for dry-run)
# ------------------------------------------------------------------
SIGNING_IDENTITY="${SIGNING_IDENTITY:-Developer ID Application}"
DEVELOPMENT_TEAM="${DEVELOPMENT_TEAM:-}"
ASC_API_KEY_P8="${ASC_API_KEY_P8:-}"
ASC_API_KEY_ID="${ASC_API_KEY_ID:-}"
ASC_ISSUER_ID="${ASC_ISSUER_ID:-}"
CREATE_DMG="${CREATE_DMG:-create-dmg}"

IDENTITIES="$(security find-identity -v -p codesigning 2>/dev/null || true)"

SIGNING_MODE="ad-hoc"
if [[ "${AD_HOC}" -eq 1 ]]; then
    SIGNING_IDENTITY=""
    if [[ "${REQUIRE_SIGNING:-0}" == "1" ]]; then
        echo "error: --ad-hoc conflicts with REQUIRE_SIGNING=1" >&2
        exit 1
    fi
    echo "note: --ad-hoc requested — skipping Developer ID signing and notarization" >&2
elif [[ -n "${DEVELOPMENT_TEAM}" ]] && { [[ -z "${SIGNING_IDENTITY}" ]] || [[ "${SIGNING_IDENTITY}" == "Developer ID Application" ]]; }; then
    resolved="$(printf '%s\n' "${IDENTITIES}" | awk -v team="(${DEVELOPMENT_TEAM})" '
        index($0, team) {
            if (match($0, /"[^"]+"/)) {
                print substr($0, RSTART + 1, RLENGTH - 2)
                exit
            }
        }')"
    if [[ -n "${resolved}" ]]; then
        SIGNING_IDENTITY="${resolved}"
    fi
fi

SIGNING_MODE="ad-hoc"
if [[ -n "${SIGNING_IDENTITY}" ]] \
    && printf '%s\n' "${IDENTITIES}" | grep -F "${SIGNING_IDENTITY}" >/dev/null; then
    SIGNING_MODE="developer-id"
else
    if [[ "${AD_HOC}" -eq 1 ]]; then
        SIGNING_IDENTITY=""
    else
        if [[ "${REQUIRE_SIGNING:-0}" == "1" ]]; then
            echo "error: REQUIRE_SIGNING=1 but signing identity '${SIGNING_IDENTITY}' is not in the keychain" >&2
            exit 1
        fi
        echo "warning: Developer ID identity '${SIGNING_IDENTITY}' not found — building ad-hoc signed" >&2
        echo "         (no notarization; for local/dry-run use only)" >&2
        SIGNING_IDENTITY=""
    fi
fi

NOTARY_READY=0
if [[ -n "${ASC_API_KEY_P8}" && -n "${ASC_API_KEY_ID}" && -n "${ASC_ISSUER_ID}" ]]; then
    NOTARY_READY=1
    if [[ "${SIGNING_MODE}" != "developer-id" ]]; then
        echo "warning: ASC API credentials found but app is ad-hoc signed — skipping notarization" >&2
        NOTARY_READY=0
    fi
elif [[ -n "${ASC_API_KEY_P8}${ASC_API_KEY_ID}${ASC_ISSUER_ID}" ]]; then
    echo "warning: partial ASC API credentials (need ASC_API_KEY_P8, ASC_API_KEY_ID, ASC_ISSUER_ID) — skipping notarization" >&2
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "DRY-RUN: Limnium macOS release plan"
    echo "  version:   ${VERSION} (tag ${TAG})"
    if [[ "${SIGNING_MODE}" == "developer-id" ]]; then
        echo "  signing:   Developer ID (${SIGNING_IDENTITY}) — Hardened Runtime + entitlements"
    else
        echo "  signing:   ad-hoc (no Developer ID signing)"
    fi
    if [[ "${NOTARY_READY}" -eq 1 ]]; then
        echo "  notarize:  yes — notarytool submit --wait, staple app and DMG"
    else
        echo "  notarize:  skipped (ASC_API_KEY_P8 / ASC_API_KEY_ID / ASC_ISSUER_ID not all set)"
    fi
    if [[ "${HOST_ONLY}" -eq 1 ]]; then
        echo "  preflight: scripts/release-preflight.sh (host-only)"
    else
        echo "  preflight: scripts/release-preflight.sh (--require-universal)"
    fi
    echo "Planned artifacts:"
    echo "  ${BUILD_DIR}/Limnium.app"
    echo "    Contents/MacOS/Limnium                  GPUI app (universal aarch64 + x86_64)"
    echo "    Contents/Helpers/limnium                embedded CLI helper"
    echo "    Contents/Helpers/limniumd               embedded daemon helper"
    echo "    Contents/Resources/AppIcon.icns         generated lake icon"
    echo "    Contents/Resources/PrivacyInfo.xcprivacy"
    echo "    Contents/Info.plist"
    echo "    Contents/Frameworks/LimniumNotify.dylib        native notification shim (compiled from packaging/macos/notify/LimniumNotify.m)"
    echo "    Contents/Frameworks/LimniumStatus.dylib        menu-bar extra shim (compiled from packaging/macos/status/LimniumStatus.m)"
    echo "    Contents/Frameworks/LimniumQuickLook.dylib     Quick Look preview shim (compiled from packaging/macos/quicklook/LimniumQuickLook.m)"
    echo "    Contents/Frameworks/LimniumTrash.dylib         native Trash shim (compiled from packaging/macos/trash/LimniumTrash.m)"
    echo "    Contents/Frameworks/LimniumKeychain.dylib      OS keychain shim (compiled from packaging/macos/keychain/LimniumKeychain.m)"
    echo "    Contents/Frameworks/LimniumPrivilege.dylib     Authorization Services shim for opt-in elevated scans (compiled from packaging/macos/privilege/LimniumPrivilege.m)"
    echo "    Contents/Frameworks/LimniumFileProviderDomain.dylib File Provider domain registration shim for Settings → Finder integration (compiled from packaging/macos/fileprovider/LimniumFileProviderDomain.m)"
    echo "    Contents/PlugIns/LimniumFileProvider.appex     read-only Finder File Provider extension (compiled from packaging/macos/fileprovider/*.m)"
    echo "    Contents/PlugIns/LimniumSpotlight.appex        read-only metadata-only Spotlight import extension (compiled from packaging/macos/spotlight/*.m)"
    if [[ "${SPARKLE_ALLOW_MISSING}" == "1" ]]; then
        echo "    Contents/Frameworks/Sparkle.framework  optional (SPARKLE_ALLOW_MISSING=1; releases-page fallback)"
    else
        echo "    Contents/Frameworks/Sparkle.framework         Sparkle ${SPARKLE_VERSION} (fetched + SHA-256 verified)"
        echo "    Contents/Frameworks/LimniumSparkle.dylib      Sparkle updater shim (compiled from packaging/macos/sparkle/LimniumSparkle.m)"
    fi
    echo "  ${OUTPUT_DIR}/Limnium-${VERSION}.dmg       notarized + stapled UDZO DMG with Applications drop link"
    echo "  ${OUTPUT_DIR}/SHA256SUMS                  SHA-256 checksum of Limnium-${VERSION}.dmg"
    echo "  (workflow) dist/sbom.cyclonedx.json       CycloneDX SBOM"
    echo "  (workflow) dist/appcast.xml               Sparkle-signed appcast entry (when SPARKLE_EDDSA_PRIVATE_KEY set)"
    echo "DRY-RUN: complete (no files written)"
    exit 0
fi

mkdir -p "${BUILD_DIR}" "${OUTPUT_DIR}"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/limnium-release.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

# ------------------------------------------------------------------
# 1. Package the app bundle (build + assemble + sign + self-test)
# ------------------------------------------------------------------
PKG_ARGS=(--output "${BUILD_DIR}" --version "${VERSION}")
if [[ "${HOST_ONLY}" -eq 1 ]]; then
    PKG_ARGS+=(--host-only)
fi
if [[ "${SIGNING_MODE}" == "developer-id" ]]; then
    PKG_ARGS+=(--sign-identity "${SIGNING_IDENTITY}")
fi
if [[ "${SPARKLE_ALLOW_MISSING}" != "1" ]]; then
    PKG_ARGS+=(--require-sparkle)
fi
"${SCRIPT_DIR}/package-macos-app.sh" "${PKG_ARGS[@]}"

APP="${BUILD_DIR}/Limnium.app"

# ------------------------------------------------------------------
# 2. Preflight audit (plist, entitlements, codesign, otool, icon, helpers)
# ------------------------------------------------------------------
PREFLIGHT_ARGS=()
if [[ "${HOST_ONLY}" -eq 0 ]]; then
    PREFLIGHT_ARGS+=(--require-universal)
fi
if [[ "${SPARKLE_ALLOW_MISSING}" != "1" ]]; then
    PREFLIGHT_ARGS+=(--require-sparkle)
fi
if [[ ${#PREFLIGHT_ARGS[@]} -gt 0 ]]; then
    "${SCRIPT_DIR}/release-preflight.sh" "${APP}" "${PREFLIGHT_ARGS[@]}"
else
    "${SCRIPT_DIR}/release-preflight.sh" "${APP}"
fi

# ------------------------------------------------------------------
# 3. Notarize + staple the app bundle (zip submission)
# ------------------------------------------------------------------
if [[ "${NOTARY_READY}" -eq 1 ]]; then
    if [[ ! -f "${ASC_API_KEY_P8}" ]]; then
        echo "error: ASC_API_KEY_P8 is not a readable file: ${ASC_API_KEY_P8}" >&2
        exit 1
    fi
    echo "=== Notarizing Limnium.app ==="
    APP_ZIP="${WORK_DIR}/Limnium-${VERSION}.zip"
    ditto -c -k --keepParent "${APP}" "${APP_ZIP}"
    xcrun notarytool submit "${APP_ZIP}" \
        --key "${ASC_API_KEY_P8}" \
        --key-id "${ASC_API_KEY_ID}" \
        --issuer "${ASC_ISSUER_ID}" \
        --wait --timeout 30m
    xcrun stapler staple "${APP}"
    xcrun stapler validate "${APP}"
else
    echo "Skipping app notarization (credentials or Developer ID signing unavailable)"
fi

# ------------------------------------------------------------------
# 4. DMG with Applications drop link
# ------------------------------------------------------------------
DMG_NAME="Limnium-${VERSION}.dmg"
DMG_PATH="${OUTPUT_DIR}/${DMG_NAME}"
rm -f "${DMG_PATH}"

STAGE="${WORK_DIR}/stage"
mkdir -p "${STAGE}"
ditto "${APP}" "${STAGE}/Limnium.app"

if [[ -x "${CREATE_DMG}" ]] || command -v "${CREATE_DMG}" >/dev/null 2>&1; then
    echo "=== Creating DMG with ${CREATE_DMG} ==="
    if ! "${CREATE_DMG}" \
        --volname "Limnium" \
        --volicon "${APP}/Contents/Resources/AppIcon.icns" \
        --window-pos 200 120 \
        --window-size 600 400 \
        --icon-size 100 \
        --app-drop-link 450 185 \
        "${DMG_PATH}" \
        "${STAGE}"; then
        echo "warning: create-dmg failed; falling back to hdiutil" >&2
        rm -f "${DMG_PATH}"
        ln -sfn /Applications "${STAGE}/Applications"
        hdiutil create -srcfolder "${STAGE}" -volname "Limnium" \
            -format UDZO -ov -o "${DMG_PATH}"
    fi
else
    echo "=== create-dmg not found; creating DMG with hdiutil ==="
    ln -sfn /Applications "${STAGE}/Applications"
    hdiutil create -srcfolder "${STAGE}" -volname "Limnium" \
        -format UDZO -ov -o "${DMG_PATH}"
fi

# ------------------------------------------------------------------
# 5. Notarize + staple the DMG
# ------------------------------------------------------------------
if [[ "${NOTARY_READY}" -eq 1 ]]; then
    echo "=== Notarizing ${DMG_NAME} ==="
    xcrun notarytool submit "${DMG_PATH}" \
        --key "${ASC_API_KEY_P8}" \
        --key-id "${ASC_API_KEY_ID}" \
        --issuer "${ASC_ISSUER_ID}" \
        --wait --timeout 30m
    xcrun stapler staple "${DMG_PATH}"
    xcrun stapler validate "${DMG_PATH}"
fi

# ------------------------------------------------------------------
# 6. Gatekeeper assessment
# ------------------------------------------------------------------
if [[ "${SIGNING_MODE}" == "developer-id" && "${NOTARY_READY}" -eq 1 ]]; then
    echo "=== Gatekeeper assessment ==="
    spctl -a -t exec -vv "${APP}"
else
    echo "=== Gatekeeper assessment (informational) ==="
    if spctl -a -t exec -vv "${APP}" 2>&1 | sed 's/^/  /'; then
        :
    else
        echo "  (rejected as expected for an ad-hoc / unnotarized build)"
    fi
fi

# ------------------------------------------------------------------
# 7. Checksums
# ------------------------------------------------------------------
(
    cd "${OUTPUT_DIR}"
    shasum -a 256 "${DMG_NAME}" > SHA256SUMS
)
echo "=== Checksums ==="
cat "${OUTPUT_DIR}/SHA256SUMS"

echo "=== Done ==="
echo "  app:       ${APP}"
echo "  dmg:       ${DMG_PATH}"
echo "  checksums: ${OUTPUT_DIR}/SHA256SUMS"
