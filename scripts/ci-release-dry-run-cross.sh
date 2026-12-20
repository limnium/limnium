#!/usr/bin/env bash
# scripts/ci-release-dry-run-cross.sh
#
# Unsigned cross-platform packaging dry-run (no secrets): builds and
# packages the host Linux release via package-linux.sh, verifies
# SHA256SUMS, unpacks the tarball, and smoke-tests the packaged binaries
# (`limnium --version`, `limnium --help`, `limniumd --version`, and
# `limnium-app --version`/`--self-test` when the app is included).
#
# Run on Linux for the full dry-run; on other hosts it validates the
# packaging script and prints the plan without writing artifacts.
#
# Environment:
#   CI_DRY_RUN_CROSS_OUT   Output directory (default: a fresh temp dir)
#   CI_DRY_RUN_WITH_APP    Set to 1 to build/include the GPUI app
#   CI_CHECKSUMS_NAME      Checksum file name (default SHA256SUMS-linux)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${CI_DRY_RUN_CROSS_OUT:-}" ]]; then
    OUT_ROOT="${CI_DRY_RUN_CROSS_OUT}"
    mkdir -p "${OUT_ROOT}"
else
    OUT_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/limnium-cross-dry-run.XXXXXX")"
fi
DIST="${OUT_ROOT}/dist"
mkdir -p "${DIST}"

# Never pick up release credentials or a branch name as a release tag.
unset SIGNING_IDENTITY DEVELOPMENT_TEAM ASC_API_KEY_P8 ASC_API_KEY_ID ASC_ISSUER_ID \
    REQUIRE_SIGNING RELEASE_TAG GITHUB_REF_NAME || true

CHECKSUMS_NAME="${CI_CHECKSUMS_NAME:-SHA256SUMS-linux}"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "=== Cross-platform release dry-run (plan only on $(uname -s)) ==="
    bash -n "${SCRIPT_DIR}/package-linux.sh"
    bash -n "${SCRIPT_DIR}/package-linux-appimage.sh"
    "${SCRIPT_DIR}/package-linux.sh" --dry-run --output "${DIST}" \
        --checksums-name "${CHECKSUMS_NAME}"
    "${SCRIPT_DIR}/package-linux-appimage.sh" --dry-run --output "${DIST}" \
        --checksums-name "${CHECKSUMS_NAME}"
    if command -v pwsh >/dev/null 2>&1 && [[ -f "${SCRIPT_DIR}/package-windows.ps1" ]]; then
        pwsh -NoProfile -File "${SCRIPT_DIR}/package-windows.ps1" -DryRun
    fi
    echo "note: run on Linux to build/package and smoke-test the Linux artifacts"
    exit 0
fi

verify_checksums() {
    local dir="$1" name="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        ( cd "${dir}" && sha256sum -c "${name}" )
    else
        ( cd "${dir}" && shasum -a 256 -c "${name}" )
    fi
}

echo "=== 1/3 Package (unsigned, no secrets) ==="
PKG_ARGS=(--output "${DIST}" --checksums-name "${CHECKSUMS_NAME}")
if [[ "${CI_DRY_RUN_WITH_APP:-0}" == "1" ]]; then
    PKG_ARGS+=(--with-app)
else
    PKG_ARGS+=(--no-app)
fi
"${SCRIPT_DIR}/package-linux.sh" "${PKG_ARGS[@]}"

if [[ "${CI_DRY_RUN_WITH_APP:-0}" == "1" ]]; then
    echo "=== Optional AppImage (appimagetool only; skipped gracefully otherwise) ==="
    "${SCRIPT_DIR}/package-linux-appimage.sh" --skip-build --output "${DIST}" \
        --checksums-name "${CHECKSUMS_NAME}"
fi

TARBALL="$(cd "${DIST}" && ls limnium-*-linux.tar.gz 2>/dev/null | head -n 1)"
if [[ -z "${TARBALL}" || ! -f "${DIST}/${TARBALL}" ]]; then
    echo "error: no Linux tarball produced in ${DIST}" >&2
    exit 1
fi

echo "=== 2/3 Verify checksums ==="
verify_checksums "${DIST}" "${CHECKSUMS_NAME}"

echo "=== 3/3 Unpack and smoke-test ==="
VERIFY="${OUT_ROOT}/verify"
rm -rf "${VERIFY}"
mkdir -p "${VERIFY}"
tar -xzf "${DIST}/${TARBALL}" -C "${VERIFY}"
ROOT="$(find "${VERIFY}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
if [[ -z "${ROOT}" ]]; then
    echo "error: tarball did not unpack to a root directory" >&2
    exit 1
fi
verify_checksums "${ROOT}" "SHA256SUMS"

"${ROOT}/bin/limnium" --version
"${ROOT}/bin/limnium" --help >/dev/null
"${ROOT}/bin/limniumd" --version
if [[ -x "${ROOT}/bin/limnium-app" ]]; then
    "${ROOT}/bin/limnium-app" --version
    "${ROOT}/bin/limnium-app" --help >/dev/null
    "${ROOT}/bin/limnium-app" --self-test
fi

if ls "${DIST}"/*.deb >/dev/null 2>&1; then
    echo "=== Optional .deb ==="
    for deb in "${DIST}"/*.deb; do
        dpkg-deb --info "${deb}" | sed -n '1,16p'
        dpkg-deb --contents "${deb}"
    done
fi

if ls "${DIST}"/*.rpm >/dev/null 2>&1 && command -v rpm >/dev/null 2>&1; then
    echo "=== Optional .rpm ==="
    for rpm_file in "${DIST}"/*.rpm; do
        rpm -qip "${rpm_file}"
        rpm -qlp "${rpm_file}"
    done
fi

if ls "${DIST}"/*.AppImage >/dev/null 2>&1; then
    echo "=== Optional AppImage ==="
    APPIMAGE_ABS="$(find "${DIST}" -maxdepth 1 -type f -name '*.AppImage' | LC_ALL=C sort | head -n 1)"
    APPIMAGE_PATH="$(cd "$(dirname "${APPIMAGE_ABS}")" && pwd)/$(basename "${APPIMAGE_ABS}")"
    chmod +x "${APPIMAGE_PATH}"
    APPSMOKE="${OUT_ROOT}/verify-appimage"
    rm -rf "${APPSMOKE}"
    mkdir -p "${APPSMOKE}"
    ( cd "${APPSMOKE}" && "${APPIMAGE_PATH}" --appimage-extract >/dev/null )
    test -x "${APPSMOKE}/squashfs-root/AppRun"
    test -f "${APPSMOKE}/squashfs-root/limnium.desktop"
    test -s "${APPSMOKE}/squashfs-root/limnium.png"
    test -x "${APPSMOKE}/squashfs-root/bin/limnium-app"
    "${APPSMOKE}/squashfs-root/AppRun" --version
    "${APPSMOKE}/squashfs-root/AppRun" --self-test
fi

echo "=== CI cross-platform release dry-run complete: ${OUT_ROOT} ==="
ls -lh "${DIST}"
