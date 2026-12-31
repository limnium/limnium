#!/usr/bin/env bash
# scripts/release-preflight.sh
#
# Release-shape audit for Limnium.app that runs locally WITHOUT Apple
# secrets (and on PR dry-runs). Checks:
#   1. Info.plist present, plutil-lint clean, required keys/values set
#      (bundle id, executable, version/build, min macOS 14, icon, Sparkle keys).
#   2. Entitlements and PrivacyInfo.xcprivacy plutil-lint clean; privacy
#      manifest present in the bundle; signed entitlements present.
#   3. AppIcon.icns present and valid.
#   4. Main executable + embedded limnium/limniumd helpers present.
#   5. codesign --verify --deep --strict + Hardened Runtime flag.
#   6. otool -L audit over every Mach-O in the bundle: no /usr/local or
#      /opt/homebrew (or other non-system) linkage.
#   7. Sparkle.framework + LimniumSparkle.dylib embedded (checked when
#      present; --require-sparkle makes their absence a failure), and
#      LimniumNotify.dylib / LimniumStatus.dylib / LimniumQuickLook.dylib /
#      LimniumTrash.dylib / LimniumKeychain.dylib /
#      LimniumPrivilege.dylib / LimniumFileProviderDomain.dylib embedded
#      (always built by package-macos-app.sh).
#   8. Finder File Provider extension embedded at
#      Contents/PlugIns/LimniumFileProvider.appex with a well-formed
#      Info.plist (NSExtension point com.apple.fileprovider-nonui, principal
#      class LimniumFileProviderExtension, XPC! package type) and executable.
#   9. Spotlight import extension embedded at
#      Contents/PlugIns/LimniumSpotlight.appex with a well-formed Info.plist
#      (NSExtension point com.apple.spotlight.import, principal class
#      LimniumSpotlightImportExtension, XPC! package type, supported content
#      type org.limnium.snapshot-manifest) and executable; the main app
#      Info.plist exports the org.limnium.snapshot-manifest UTI for .lim
#      snapshot manifests.
#  10. spctl assessment (informational; ad-hoc builds fail pre-notarization).
#
# Usage:
#   scripts/release-preflight.sh path/to/Limnium.app [--require-universal]
#                                [--require-sparkle] [--allow-unsigned]
#
# Exit status: 0 on all-pass, 1 on any failure, 2 on usage errors.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

REQUIRE_UNIVERSAL=0
REQUIRE_SPARKLE=0
ALLOW_UNSIGNED=0
APP_PATH=""

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --require-universal) REQUIRE_UNIVERSAL=1; shift ;;
        --require-sparkle) REQUIRE_SPARKLE=1; shift ;;
        --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
        *)
            if [[ -n "${APP_PATH}" ]]; then
                echo "Unexpected argument: $1" >&2
                exit 2
            fi
            APP_PATH="$1"; shift ;;
    esac
done

if [[ -z "${APP_PATH}" ]]; then
    usage >&2
    exit 2
fi
if [[ ! -d "${APP_PATH}" ]]; then
    echo "FAIL: app bundle does not exist: ${APP_PATH}" >&2
    exit 1
fi

FAILURES=0
section() { echo; echo "== $* =="; }
pass() { echo "  ok: $*"; }
fail() { echo "  FAIL: $*"; FAILURES=$((FAILURES + 1)); }
info() { echo "  info: $*"; }

TMPDIR_PF="$(mktemp -d "${TMPDIR:-/tmp}/limnium-preflight.XXXXXX")"
trap 'rm -rf "${TMPDIR_PF}"' EXIT

PLIST="${APP_PATH}/Contents/Info.plist"
plist_get() {
    plutil -extract "$2" raw -o - "$1" 2>/dev/null || true
}

# ------------------------------------------------------------------
section "Info.plist"
# ------------------------------------------------------------------
if [[ ! -f "${PLIST}" ]]; then
    fail "missing ${PLIST}"
else
    if plutil -lint "${PLIST}" >/dev/null 2>&1; then
        pass "plutil -lint Info.plist"
    else
        fail "plutil -lint Info.plist"
    fi

    expect_plist() {
        local key="$1" expected="$2" actual
        actual="$(plist_get "${PLIST}" "${key}")"
        if [[ "${actual}" == "${expected}" ]]; then
            pass "${key} = ${actual}"
        else
            fail "${key} = '${actual:-<missing>}' (expected '${expected}')"
        fi
    }
    expect_plist CFBundleIdentifier "com.limnium.Limnium"
    expect_plist CFBundleExecutable "Limnium"
    expect_plist CFBundleIconFile "AppIcon"
    expect_plist SUFeedURL "https://www.limnium.org/updates/appcast.xml"
    expect_plist SUAutomaticallyUpdate "false"
    expect_plist SUShowReleaseNotes "true"
    expect_plist SUEnableAutomaticChecks "true"
    expect_plist SUEnableInstallerLauncherService "true"
    expect_plist SUScheduledCheckInterval "604800"

    for key in CFBundleDisplayName CFBundleName CFBundleShortVersionString \
        CFBundleVersion LSMinimumSystemVersion LSApplicationCategoryType \
        NSHumanReadableCopyright SUPublicEDKey; do
        value="$(plist_get "${PLIST}" "${key}")"
        if [[ -n "${value}" ]]; then
            pass "${key} present"
        else
            fail "Info.plist missing ${key}"
        fi
    done

    min_os="$(plist_get "${PLIST}" "LSMinimumSystemVersion")"
    if [[ "${min_os}" =~ ^([0-9]+) ]] && (( BASH_REMATCH[1] >= 14 )); then
        pass "LSMinimumSystemVersion ${min_os} (macOS 14+)"
    else
        fail "LSMinimumSystemVersion '${min_os}' must be >= 14.0"
    fi

    version="$(plist_get "${PLIST}" "CFBundleVersion")"
    if [[ "${version}" =~ ^[0-9]+$ ]]; then
        pass "CFBundleVersion numeric (${version})"
    else
        fail "CFBundleVersion '${version}' must be numeric"
    fi
fi

# ------------------------------------------------------------------
section "Entitlements and privacy manifest"
# ------------------------------------------------------------------
for f in "${REPO_ROOT}/packaging/macos/Limnium.entitlements" \
    "${REPO_ROOT}/packaging/macos/PrivacyInfo.xcprivacy" \
    "${REPO_ROOT}/packaging/macos/fileprovider/LimniumFileProvider.entitlements" \
    "${REPO_ROOT}/packaging/macos/spotlight/LimniumSpotlight.entitlements"; do
    if [[ ! -f "${f}" ]]; then
        fail "missing ${f}"
    elif plutil -lint "${f}" >/dev/null 2>&1; then
        pass "plutil -lint ${f#${REPO_ROOT}/}"
    else
        fail "plutil -lint ${f}"
    fi
done

PRIVACY_BUNDLE="${APP_PATH}/Contents/Resources/PrivacyInfo.xcprivacy"
if [[ ! -f "${PRIVACY_BUNDLE}" ]]; then
    fail "missing Contents/Resources/PrivacyInfo.xcprivacy"
elif plutil -lint "${PRIVACY_BUNDLE}" >/dev/null 2>&1; then
    pass "plutil -lint bundled PrivacyInfo.xcprivacy"
else
    fail "plutil -lint bundled PrivacyInfo.xcprivacy"
fi

if [[ "${ALLOW_UNSIGNED}" -eq 0 ]]; then
    if codesign -d --entitlements :- "${APP_PATH}" > "${TMPDIR_PF}/entitlements.plist" 2>/dev/null && \
        [[ -s "${TMPDIR_PF}/entitlements.plist" ]]; then
        if plutil -lint "${TMPDIR_PF}/entitlements.plist" >/dev/null 2>&1; then
            pass "signed entitlements plutil-lint clean"
        else
            fail "signed entitlements are not valid XML"
        fi
    else
        fail "app signature carries no entitlements"
    fi
fi

# ------------------------------------------------------------------
section "Packaging sources"
# ------------------------------------------------------------------
for f in "${REPO_ROOT}/packaging/macos/fileprovider/LimniumFileProviderDomain.m" \
    "${REPO_ROOT}/packaging/macos/fileprovider/LimniumFileProviderDomain.h"; do
    if [[ -f "${f}" ]]; then
        pass "${f#${REPO_ROOT}/} present"
    else
        fail "missing ${f#${REPO_ROOT}/}"
    fi
done

# ------------------------------------------------------------------
section "Icon and resources"
# ------------------------------------------------------------------
ICON_BUNDLE="${APP_PATH}/Contents/Resources/AppIcon.icns"
ICON_TYPE="$(file -b "${ICON_BUNDLE}" 2>/dev/null || true)"
case "${ICON_TYPE}" in
    *[Ii]con*) ICON_OK=1 ;;
    *) ICON_OK=0 ;;
esac
if [[ -s "${ICON_BUNDLE}" && "${ICON_OK}" -eq 1 ]]; then
    pass "Contents/Resources/AppIcon.icns present and valid"
else
    fail "Contents/Resources/AppIcon.icns missing or not a valid icns"
fi

# ------------------------------------------------------------------
section "Executables and helpers"
# ------------------------------------------------------------------
for spec in "Contents/MacOS/Limnium" "Contents/Helpers/limnium" "Contents/Helpers/limniumd"; do
    path="${APP_PATH}/${spec}"
    if [[ -f "${path}" && -x "${path}" ]]; then
        pass "${spec} present and executable"
    else
        fail "${spec} missing or not executable"
    fi
done

for spec in "Contents/MacOS/Limnium" "Contents/Helpers/limnium" "Contents/Helpers/limniumd"; do
    path="${APP_PATH}/${spec}"
    [[ -f "${path}" ]] || continue
    archs="$(lipo -archs "${path}" 2>/dev/null || true)"
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        if [[ "${archs}" == *arm64* && "${archs}" == *x86_64* ]]; then
            pass "${spec} universal (${archs})"
        else
            fail "${spec} is not universal: ${archs}"
        fi
    else
        info "${spec} architectures: ${archs}"
    fi
done

# ------------------------------------------------------------------
section "Finder File Provider extension"
# ------------------------------------------------------------------
APPEX="${APP_PATH}/Contents/PlugIns/LimniumFileProvider.appex"
APPEX_PLIST="${APPEX}/Contents/Info.plist"
APPEX_BIN="${APPEX}/Contents/MacOS/LimniumFileProvider"
if [[ -d "${APPEX}" ]]; then
    pass "Contents/PlugIns/LimniumFileProvider.appex present"
else
    fail "missing Contents/PlugIns/LimniumFileProvider.appex"
fi
appex_plist_get() {
    plutil -extract "$1" raw -o - "${APPEX_PLIST}" 2>/dev/null || true
}
if [[ -f "${APPEX_PLIST}" ]]; then
    if plutil -lint "${APPEX_PLIST}" >/dev/null 2>&1; then
        pass "plutil -lint appex Info.plist"
    else
        fail "plutil -lint appex Info.plist"
    fi
    appex_expect() {
        local key="$1" expected="$2" actual
        actual="$(appex_plist_get "${key}")"
        if [[ "${actual}" == "${expected}" ]]; then
            pass "appex ${key} = ${actual}"
        else
            fail "appex ${key} = '${actual:-<missing>}' (expected '${expected}')"
        fi
    }
    appex_expect CFBundleIdentifier "com.limnium.Limnium.FileProvider"
    appex_expect CFBundleExecutable "LimniumFileProvider"
    appex_expect CFBundlePackageType "XPC!"
    appex_expect NSExtension.NSExtensionPointIdentifier "com.apple.fileprovider-nonui"
    appex_expect NSExtension.NSExtensionPrincipalClass "LimniumFileProviderExtension"
    for key in CFBundleShortVersionString CFBundleVersion LSMinimumSystemVersion; do
        value="$(appex_plist_get "${key}")"
        if [[ -n "${value}" ]]; then
            pass "appex ${key} present"
        else
            fail "appex Info.plist missing ${key}"
        fi
    done
else
    fail "missing appex Info.plist (${APPEX_PLIST})"
fi
if [[ -f "${APPEX_BIN}" && -x "${APPEX_BIN}" ]]; then
    pass "appex executable present and executable"
else
    fail "appex executable missing or not executable (${APPEX_BIN})"
fi
if [[ -f "${APPEX_BIN}" ]]; then
    appex_archs="$(lipo -archs "${APPEX_BIN}" 2>/dev/null || true)"
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        if [[ "${appex_archs}" == *arm64* && "${appex_archs}" == *x86_64* ]]; then
            pass "appex executable universal (${appex_archs})"
        else
            fail "appex executable is not universal: ${appex_archs}"
        fi
    else
        info "appex executable architectures: ${appex_archs}"
    fi
fi

# ------------------------------------------------------------------
section "Spotlight import extension"
# ------------------------------------------------------------------
SPOT_APPEX="${APP_PATH}/Contents/PlugIns/LimniumSpotlight.appex"
SPOT_PLIST="${SPOT_APPEX}/Contents/Info.plist"
SPOT_BIN="${SPOT_APPEX}/Contents/MacOS/LimniumSpotlight"
if [[ -d "${SPOT_APPEX}" ]]; then
    pass "Contents/PlugIns/LimniumSpotlight.appex present"
else
    fail "missing Contents/PlugIns/LimniumSpotlight.appex"
fi
spot_plist_get() {
    plutil -extract "$1" raw -o - "${SPOT_PLIST}" 2>/dev/null || true
}
if [[ -f "${SPOT_PLIST}" ]]; then
    if plutil -lint "${SPOT_PLIST}" >/dev/null 2>&1; then
        pass "plutil -lint Spotlight appex Info.plist"
    else
        fail "plutil -lint Spotlight appex Info.plist"
    fi
    spot_expect() {
        local key="$1" expected="$2" actual
        actual="$(spot_plist_get "${key}")"
        if [[ "${actual}" == "${expected}" ]]; then
            pass "Spotlight appex ${key} = ${actual}"
        else
            fail "Spotlight appex ${key} = '${actual:-<missing>}' (expected '${expected}')"
        fi
    }
    spot_expect CFBundleIdentifier "com.limnium.Limnium.Spotlight"
    spot_expect CFBundleExecutable "LimniumSpotlight"
    spot_expect CFBundlePackageType "XPC!"
    spot_expect NSExtension.NSExtensionPointIdentifier "com.apple.spotlight.import"
    spot_expect NSExtension.NSExtensionPrincipalClass "LimniumSpotlightImportExtension"
    spot_content_types="$(plutil -extract NSExtension.NSExtensionAttributes.CSSupportedContentTypes json -o - "${SPOT_PLIST}" 2>/dev/null || true)"
    if printf '%s\n' "${spot_content_types}" | grep -F '"org.limnium.snapshot-manifest"' >/dev/null; then
        pass "Spotlight appex CSSupportedContentTypes contains org.limnium.snapshot-manifest"
    else
        fail "Spotlight appex CSSupportedContentTypes missing org.limnium.snapshot-manifest"
    fi
    for key in CFBundleShortVersionString CFBundleVersion LSMinimumSystemVersion; do
        value="$(spot_plist_get "${key}")"
        if [[ -n "${value}" ]]; then
            pass "Spotlight appex ${key} present"
        else
            fail "Spotlight appex Info.plist missing ${key}"
        fi
    done
else
    fail "missing Spotlight appex Info.plist (${SPOT_PLIST})"
fi
if [[ -f "${SPOT_BIN}" && -x "${SPOT_BIN}" ]]; then
    pass "Spotlight appex executable present and executable"
else
    fail "Spotlight appex executable missing or not executable (${SPOT_BIN})"
fi
if [[ -f "${SPOT_BIN}" ]]; then
    spot_archs="$(lipo -archs "${SPOT_BIN}" 2>/dev/null || true)"
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        if [[ "${spot_archs}" == *arm64* && "${spot_archs}" == *x86_64* ]]; then
            pass "Spotlight appex executable universal (${spot_archs})"
        else
            fail "Spotlight appex executable is not universal: ${spot_archs}"
        fi
    else
        info "Spotlight appex executable architectures: ${spot_archs}"
    fi
fi

# The main app Info.plist must export the snapshot-manifest UTI so .lim
# snapshot manifests resolve to org.limnium.snapshot-manifest and route to
# the Spotlight import extension.
PLISTBUDDY="/usr/libexec/PlistBuddy"
if [[ -x "${PLISTBUDDY}" ]]; then
    uti_index=""
    if [[ -f "${PLIST}" ]]; then
        idx=0
        while true; do
            ident="$("${PLISTBUDDY}" -c "Print :UTExportedTypeDeclarations:${idx}:UTTypeIdentifier" "${PLIST}" 2>/dev/null || true)"
            [[ -n "${ident}" ]] || break
            if [[ "${ident}" == "org.limnium.snapshot-manifest" ]]; then
                uti_index="${idx}"
                break
            fi
            idx=$((idx + 1))
        done
    fi
    if [[ -n "${uti_index}" ]]; then
        pass "Info.plist UTExportedTypeDeclarations includes org.limnium.snapshot-manifest"
        uti_ext="$("${PLISTBUDDY}" -c "Print :UTExportedTypeDeclarations:${uti_index}:UTTypeTagSpecification:public.filename-extension:0" "${PLIST}" 2>/dev/null || true)"
        if [[ "${uti_ext}" == "lim" ]]; then
            pass "Info.plist UTI public.filename-extension = lim"
        else
            fail "Info.plist UTI public.filename-extension = '${uti_ext:-<missing>}' (expected 'lim')"
        fi
    else
        fail "Info.plist UTExportedTypeDeclarations missing org.limnium.snapshot-manifest"
    fi
else
    info "PlistBuddy unavailable; skipping exported snapshot-manifest UTI check"
fi

# ------------------------------------------------------------------
section "Code signature"
# ------------------------------------------------------------------
SIGNED=0
if [[ "${ALLOW_UNSIGNED}" -eq 1 ]]; then
    info "--allow-unsigned set; skipping signature requirements"
else
    if codesign --verify --deep --strict --verbose=2 "${APP_PATH}" > "${TMPDIR_PF}/codesign.txt" 2>&1; then
        pass "codesign --verify --deep --strict"
        SIGNED=1
    else
        fail "codesign --verify --deep --strict"
        sed 's/^/    /' "${TMPDIR_PF}/codesign.txt" || true
    fi
    CODESIGN_INFO="$(codesign -d --verbose=4 "${APP_PATH}" 2>&1 || true)"
    if printf '%s\n' "${CODESIGN_INFO}" | grep -F "runtime)" >/dev/null; then
        pass "Hardened Runtime flag set (app bundle)"
    else
        fail "Hardened Runtime flag not set on app bundle"
    fi
    for spec in "Contents/MacOS/Limnium" "Contents/Helpers/limnium" "Contents/Helpers/limniumd" \
        "Contents/PlugIns/LimniumFileProvider.appex/Contents/MacOS/LimniumFileProvider" \
        "Contents/PlugIns/LimniumSpotlight.appex/Contents/MacOS/LimniumSpotlight"; do
        BIN="${APP_PATH}/${spec}"
        [[ -f "${BIN}" ]] || continue
        CODESIGN_INFO="$(codesign -d --verbose=4 "${BIN}" 2>&1 || true)"
        if printf '%s\n' "${CODESIGN_INFO}" | grep -F "runtime)" >/dev/null; then
            pass "Hardened Runtime flag set (${spec})"
        else
            fail "Hardened Runtime flag not set on ${spec}"
        fi
    done
    APPEX="${APP_PATH}/Contents/PlugIns/LimniumFileProvider.appex"
    if [[ -d "${APPEX}" ]]; then
        if codesign --verify --deep --strict --verbose=2 "${APPEX}" > "${TMPDIR_PF}/codesign-appex.txt" 2>&1; then
            pass "codesign --verify --deep --strict (appex)"
        else
            fail "codesign --verify --deep --strict (appex)"
            sed 's/^/    /' "${TMPDIR_PF}/codesign-appex.txt" || true
        fi
    fi
    APPEX="${APP_PATH}/Contents/PlugIns/LimniumSpotlight.appex"
    if [[ -d "${APPEX}" ]]; then
        if codesign --verify --deep --strict --verbose=2 "${APPEX}" > "${TMPDIR_PF}/codesign-spotlight-appex.txt" 2>&1; then
            pass "codesign --verify --deep --strict (Spotlight appex)"
        else
            fail "codesign --verify --deep --strict (Spotlight appex)"
            sed 's/^/    /' "${TMPDIR_PF}/codesign-spotlight-appex.txt" || true
        fi
    fi
fi

# ------------------------------------------------------------------
section "otool -L dependency audit (no Homebrew/build paths)"
# ------------------------------------------------------------------
AUDITED=0
BAD_DEPS=0
OT_TMP="${TMPDIR_PF}/otool.txt"
while IFS= read -r -d '' file; do
    FILE_TYPE="$(file -b "${file}" 2>/dev/null || true)"
    case "${FILE_TYPE}" in
        *Mach-O*) ;;
        *) continue ;;
    esac
    AUDITED=$((AUDITED + 1))
    if ! otool -L "${file}" > "${OT_TMP}" 2>/dev/null; then
        continue
    fi
    while IFS= read -r line; do
        [[ -n "${line}" ]] || continue
        # Dependency lines are indented; fat-binary headers ("path (arch):")
        # start in column 0 and must be skipped.
        [[ "${line}" == [[:space:]]* ]] || continue
        dep="$(printf '%s\n' "${line}" | awk '{print $1}')"
        case "${dep}" in
            @rpath/*|@executable_path/*|@loader_path/*|/System/Library/*|/usr/lib/*|/Library/Frameworks/*)
                ;;
            *)
                echo "  FAIL: ${file#${APP_PATH}/} links ${dep}"
                BAD_DEPS=$((BAD_DEPS + 1))
                ;;
        esac
    done < <(tail -n +2 "${OT_TMP}")
done < <(find "${APP_PATH}" -type f -print0)

if [[ "${AUDITED}" -eq 0 ]]; then
    fail "no Mach-O binaries found to audit"
elif [[ "${BAD_DEPS}" -eq 0 ]]; then
    pass "audited ${AUDITED} Mach-O binaries — no Homebrew or build paths"
else
    fail "${BAD_DEPS} non-system dependency path(s) found"
fi

# ------------------------------------------------------------------
section "Embedded frameworks"
# ------------------------------------------------------------------
SPARKLE_FW="${APP_PATH}/Contents/Frameworks/Sparkle.framework"
SPARKLE_SHIM="${APP_PATH}/Contents/Frameworks/LimniumSparkle.dylib"
NOTIFY_SHIM="${APP_PATH}/Contents/Frameworks/LimniumNotify.dylib"
STATUS_SHIM="${APP_PATH}/Contents/Frameworks/LimniumStatus.dylib"
QUICKLOOK_SHIM="${APP_PATH}/Contents/Frameworks/LimniumQuickLook.dylib"
TRASH_SHIM="${APP_PATH}/Contents/Frameworks/LimniumTrash.dylib"
KEYCHAIN_SHIM="${APP_PATH}/Contents/Frameworks/LimniumKeychain.dylib"
ENCLAVE_SHIM="${APP_PATH}/Contents/Frameworks/LimniumEnclave.dylib"
PRIVILEGE_SHIM="${APP_PATH}/Contents/Frameworks/LimniumPrivilege.dylib"
FILE_PROVIDER_DOMAIN_SHIM="${APP_PATH}/Contents/Frameworks/LimniumFileProviderDomain.dylib"
if [[ -f "${NOTIFY_SHIM}" ]]; then
    pass "LimniumNotify.dylib embedded"
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        notify_archs="$(lipo -archs "${NOTIFY_SHIM}" 2>/dev/null || true)"
        if [[ "${notify_archs}" == *arm64* && "${notify_archs}" == *x86_64* ]]; then
            pass "LimniumNotify.dylib universal (${notify_archs})"
        else
            fail "LimniumNotify.dylib is not universal: ${notify_archs}"
        fi
    fi
else
    fail "LimniumNotify.dylib missing (Contents/Frameworks)"
fi
if [[ -f "${STATUS_SHIM}" ]]; then
    pass "LimniumStatus.dylib embedded"
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        status_archs="$(lipo -archs "${STATUS_SHIM}" 2>/dev/null || true)"
        if [[ "${status_archs}" == *arm64* && "${status_archs}" == *x86_64* ]]; then
            pass "LimniumStatus.dylib universal (${status_archs})"
        else
            fail "LimniumStatus.dylib is not universal: ${status_archs}"
        fi
    fi
else
    fail "LimniumStatus.dylib missing (Contents/Frameworks)"
fi
if [[ -f "${QUICKLOOK_SHIM}" ]]; then
    pass "LimniumQuickLook.dylib embedded"
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        quicklook_archs="$(lipo -archs "${QUICKLOOK_SHIM}" 2>/dev/null || true)"
        if [[ "${quicklook_archs}" == *arm64* && "${quicklook_archs}" == *x86_64* ]]; then
            pass "LimniumQuickLook.dylib universal (${quicklook_archs})"
        else
            fail "LimniumQuickLook.dylib is not universal: ${quicklook_archs}"
        fi
    fi
else
    fail "LimniumQuickLook.dylib missing (Contents/Frameworks)"
fi
if [[ -f "${TRASH_SHIM}" ]]; then
    pass "LimniumTrash.dylib embedded"
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        trash_archs="$(lipo -archs "${TRASH_SHIM}" 2>/dev/null || true)"
        if [[ "${trash_archs}" == *arm64* && "${trash_archs}" == *x86_64* ]]; then
            pass "LimniumTrash.dylib universal (${trash_archs})"
        else
            fail "LimniumTrash.dylib is not universal: ${trash_archs}"
        fi
    fi
else
    fail "LimniumTrash.dylib missing (Contents/Frameworks)"
fi
if [[ -f "${KEYCHAIN_SHIM}" ]]; then
    pass "LimniumKeychain.dylib embedded"
    if otool -L "${KEYCHAIN_SHIM}" 2>/dev/null | grep -F "Security.framework" >/dev/null; then
        pass "LimniumKeychain.dylib links Security.framework"
    else
        fail "LimniumKeychain.dylib does not link Security.framework"
    fi
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        keychain_archs="$(lipo -archs "${KEYCHAIN_SHIM}" 2>/dev/null || true)"
        if [[ "${keychain_archs}" == *arm64* && "${keychain_archs}" == *x86_64* ]]; then
            pass "LimniumKeychain.dylib universal (${keychain_archs})"
        else
            fail "LimniumKeychain.dylib is not universal: ${keychain_archs}"
        fi
    fi
else
    fail "LimniumKeychain.dylib missing (Contents/Frameworks)"
fi
if [[ -f "${ENCLAVE_SHIM}" ]]; then
    pass "LimniumEnclave.dylib embedded"
    if otool -L "${ENCLAVE_SHIM}" 2>/dev/null | grep -F "CryptoKit.framework" >/dev/null; then
        pass "LimniumEnclave.dylib links CryptoKit.framework"
    else
        fail "LimniumEnclave.dylib does not link CryptoKit.framework"
    fi
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        enclave_archs="$(lipo -archs "${ENCLAVE_SHIM}" 2>/dev/null || true)"
        if [[ "${enclave_archs}" == *arm64* && "${enclave_archs}" == *x86_64* ]]; then
            pass "LimniumEnclave.dylib universal (${enclave_archs})"
        else
            fail "LimniumEnclave.dylib is not universal: ${enclave_archs}"
        fi
    fi
else
    fail "LimniumEnclave.dylib missing (Contents/Frameworks)"
fi
if [[ -f "${PRIVILEGE_SHIM}" ]]; then
    pass "LimniumPrivilege.dylib embedded"
    if otool -L "${PRIVILEGE_SHIM}" 2>/dev/null | grep -F "Security.framework" >/dev/null; then
        pass "LimniumPrivilege.dylib links Security.framework"
    else
        fail "LimniumPrivilege.dylib does not link Security.framework"
    fi
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        privilege_archs="$(lipo -archs "${PRIVILEGE_SHIM}" 2>/dev/null || true)"
        if [[ "${privilege_archs}" == *arm64* && "${privilege_archs}" == *x86_64* ]]; then
            pass "LimniumPrivilege.dylib universal (${privilege_archs})"
        else
            fail "LimniumPrivilege.dylib is not universal: ${privilege_archs}"
        fi
    fi
else
    fail "LimniumPrivilege.dylib missing (Contents/Frameworks)"
fi
if [[ -f "${FILE_PROVIDER_DOMAIN_SHIM}" && -s "${FILE_PROVIDER_DOMAIN_SHIM}" ]]; then
    pass "LimniumFileProviderDomain.dylib embedded"
    if otool -L "${FILE_PROVIDER_DOMAIN_SHIM}" 2>/dev/null | grep -F "FileProvider.framework" >/dev/null; then
        pass "LimniumFileProviderDomain.dylib links FileProvider.framework"
    else
        fail "LimniumFileProviderDomain.dylib does not link FileProvider.framework"
    fi
    if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
        fp_domain_archs="$(lipo -archs "${FILE_PROVIDER_DOMAIN_SHIM}" 2>/dev/null || true)"
        if [[ "${fp_domain_archs}" == *arm64* && "${fp_domain_archs}" == *x86_64* ]]; then
            pass "LimniumFileProviderDomain.dylib universal (${fp_domain_archs})"
        else
            fail "LimniumFileProviderDomain.dylib is not universal: ${fp_domain_archs}"
        fi
    fi
else
    fail "LimniumFileProviderDomain.dylib missing or empty (Contents/Frameworks)"
fi
if [[ -d "${SPARKLE_FW}" ]]; then
    if [[ -f "${SPARKLE_FW}/Versions/Current/Sparkle" || -f "${SPARKLE_FW}/Sparkle" || -f "${SPARKLE_FW}/Versions/B/Sparkle" ]]; then
        SPARKLE_FW_VERSION="$(plist_get "${SPARKLE_FW}/Resources/Info.plist" CFBundleShortVersionString)"
        pass "Sparkle.framework embedded${SPARKLE_FW_VERSION:+ (Sparkle ${SPARKLE_FW_VERSION})}"
    else
        fail "Sparkle.framework present but missing its binary"
    fi
    if [[ -f "${SPARKLE_SHIM}" ]]; then
        if otool -L "${SPARKLE_SHIM}" 2>/dev/null | grep -F "Sparkle.framework/Versions/" >/dev/null; then
            pass "LimniumSparkle.dylib embedded and links Sparkle.framework"
        else
            fail "LimniumSparkle.dylib does not link Sparkle.framework"
        fi
        if [[ "${REQUIRE_UNIVERSAL}" -eq 1 ]]; then
            shim_archs="$(lipo -archs "${SPARKLE_SHIM}" 2>/dev/null || true)"
            if [[ "${shim_archs}" == *arm64* && "${shim_archs}" == *x86_64* ]]; then
                pass "LimniumSparkle.dylib universal (${shim_archs})"
            else
                fail "LimniumSparkle.dylib is not universal: ${shim_archs}"
            fi
        fi
    else
        fail "LimniumSparkle.dylib missing while Sparkle.framework is embedded"
    fi
elif [[ "${REQUIRE_SPARKLE}" -eq 1 ]]; then
    fail "Sparkle.framework not embedded (--require-sparkle)"
else
    info "Sparkle.framework not embedded (optional; see docs/release.md)"
    if [[ -e "${SPARKLE_SHIM}" ]]; then
        fail "LimniumSparkle.dylib present without Sparkle.framework"
    fi
fi

# ------------------------------------------------------------------
section "spctl assessment (informational)"
# ------------------------------------------------------------------
if spctl -a -t exec -vv "${APP_PATH}" > "${TMPDIR_PF}/spctl.txt" 2>&1; then
    pass "spctl accepted"
else
    if [[ "${SIGNED}" -eq 1 ]]; then
        info "spctl rejected (expected for ad-hoc or pre-notarization builds)"
    else
        info "spctl rejected (unsigned build)"
    fi
    sed 's/^/    /' "${TMPDIR_PF}/spctl.txt" || true
fi

echo
if [[ "${FAILURES}" -ne 0 ]]; then
    echo "Preflight: FAIL (${FAILURES} check(s))"
    exit 1
fi
echo "Preflight: PASS"
exit 0
