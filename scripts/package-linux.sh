#!/usr/bin/env bash
# scripts/package-linux.sh
#
# Build and package a Linux release of Limnium:
#   limnium        command-line client (limnium-cli)
#   limniumd       resident daemon (limnium-cli)
#   limnium-app    GPUI desktop app (limnium-app, when built/present)
#
# Outputs (deterministic tar.gz; .deb when dpkg-deb is available;
# .rpm when rpmbuild is available):
#   <output>/limnium-<version>-<arch>-linux.tar.gz
#   <output>/limnium_<version>_<deb-arch>.deb       (optional, dpkg-deb only)
#   <output>/limnium-<version>-1.<arch>.rpm         (optional, rpmbuild only)
#   <output>/SHA256SUMS                             (or --checksums-name NAME)
#
# The tarball root limnium-<version>-<arch>-linux/ contains:
#   bin/limnium, bin/limniumd, bin/limnium-app (optional)
#   share/doc/limnium/README.md
#   share/systemd/user/limniumd.service
#   share/man/man1/limnium*.1                roff man pages (limnium, every
#                                             subcommand, limniumd)
#   share/bash-completion/completions/limnium, share/zsh/site-functions/_limnium,
#   share/fish/vendor_completions.d/limnium.fish   shell completions
#   SHA256SUMS                                     (checksums of the files above)
#
# Reproducibility: SOURCE_DATE_EPOCH (default: last git commit time),
# TZ=UTC, LC_ALL=C, fixed file modes and mtimes, sorted GNU tar entries,
# `gzip -n`. Uses GNU tar on Linux; falls back to bsdtar on macOS for
# local --skip-build testing.
#
# Usage:
#   scripts/package-linux.sh [options]
#
# Options:
#   --output DIR               Output directory (default: <repo>/dist)
#   --version X.Y.Z            Release version (default: workspace version)
#   --arch ARCH                Artifact arch: x86_64 or aarch64
#                              (default: host arch, normalized)
#   --bin-dir DIR              Read prebuilt binaries from DIR
#                              (requires --skip-build; default: target/release)
#   --skip-build              Reuse existing release binaries (no cargo build)
#   --with-app                Also build the GPUI desktop app (cargo build -p limnium-app)
#   --no-app                  Never include limnium-app even if present
#   --no-deb                  Do not build a .deb even when dpkg-deb exists
#   --no-rpm                  Do not build an .rpm even when rpmbuild exists
#   --checksums-name NAME     Outer checksum file name (default: SHA256SUMS)
#   --host-only               Build only the host architecture (default; no
#                              cross builds are configured)
#   --dry-run                 Print the plan and exit without writing files
#   -h, --help                Show this help
#
# Environment:
#   CARGO (default: cargo), CARGO_TARGET_DIR, SOURCE_DATE_EPOCH, TAR, GZIP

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
WITH_APP=0
NO_APP=0
HOST_ONLY=0
NO_DEB=0
NO_RPM=0
DRY_RUN=0
CHECKSUMS_NAME="SHA256SUMS"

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
        --checksums-name)
            [[ $# -ge 2 ]] || { echo "error: --checksums-name needs a value" >&2; exit 2; }
            CHECKSUMS_NAME="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --with-app) WITH_APP=1; shift ;;
        --no-app) NO_APP=1; shift ;;
        --no-deb) NO_DEB=1; shift ;;
        --no-rpm) NO_RPM=1; shift ;;
        --host-only) HOST_ONLY=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "${WITH_APP}" -eq 1 && "${NO_APP}" -eq 1 ]]; then
    echo "error: --with-app conflicts with --no-app" >&2
    exit 2
fi
if [[ -n "${BIN_DIR}" && "${SKIP_BUILD}" -eq 0 ]]; then
    echo "error: --bin-dir requires --skip-build" >&2
    exit 2
fi
if ! [[ "${CHECKSUMS_NAME}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "error: invalid --checksums-name: ${CHECKSUMS_NAME}" >&2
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

deb_arch_for() {
    case "$1" in
        x86_64) echo "amd64" ;;
        aarch64) echo "arm64" ;;
        *) echo "" ;;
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
if [[ "${HOST_ONLY}" -eq 1 && "${ARCH}" != "${HOST_ARCH}" ]]; then
    echo "error: --host-only requested but --arch ${ARCH} differs from host arch ${HOST_ARCH}" >&2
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

TARBALL_NAME="limnium-${VERSION}-${ARCH}-linux.tar.gz"
ROOT_NAME="limnium-${VERSION}-${ARCH}-linux"
TARBALL_PATH="${OUTPUT_DIR}/${TARBALL_NAME}"
DEB_ARCH="$(deb_arch_for "${ARCH}")"
DEB_NAME=""
if [[ -n "${DEB_ARCH}" ]]; then
    DEB_NAME="limnium_${VERSION}_${DEB_ARCH}.deb"
fi
RPM_NAME="limnium-${VERSION}-1.${ARCH}.rpm"
CHECKSUMS_PATH="${OUTPUT_DIR}/${CHECKSUMS_NAME}"
TEMPLATE="${REPO_ROOT}/packaging/linux/README.md.in"
UNIT_FILE="${REPO_ROOT}/packaging/linux/limniumd.service"
SPEC_TEMPLATE="${REPO_ROOT}/packaging/linux/limnium.spec.in"

APP_BIN="${BIN_DIR}/limnium-app"
APP_INCLUDED=0
if [[ "${NO_APP}" -eq 0 && -f "${APP_BIN}" ]]; then
    APP_INCLUDED=1
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "DRY-RUN: Limnium Linux release plan"
    echo "  version:    ${VERSION}"
    echo "  arch:       ${ARCH} (host ${HOST_ARCH})"
    echo "  output:     ${OUTPUT_DIR}"
    echo "  bin dir:    ${BIN_DIR}"
    if [[ "${SKIP_BUILD}" -eq 1 ]]; then
        echo "  build:      skipped (--skip-build)"
    else
        echo "  build:      cargo build --release --locked -p limnium-cli --bins"
        if [[ "${WITH_APP}" -eq 1 ]]; then
            echo "  app build:  cargo build --release --locked -p limnium-app"
        fi
    fi
    if [[ "${NO_APP}" -eq 1 ]]; then
        echo "  app:        excluded (--no-app)"
    elif [[ "${APP_INCLUDED}" -eq 1 ]]; then
        echo "  app:        ${APP_BIN} (included)"
    elif [[ "${WITH_APP}" -eq 1 ]]; then
        echo "  app:        built by --with-app and included"
    else
        echo "  app:        not built; CLI + daemon only"
    fi
    if [[ "${NO_DEB}" -eq 1 || -z "${DEB_NAME}" ]]; then
        echo "  deb:        skipped"
    elif command -v dpkg-deb >/dev/null 2>&1; then
        echo "  deb:        ${OUTPUT_DIR}/${DEB_NAME} (dpkg-deb)"
    else
        echo "  deb:        dpkg-deb not found; skipped gracefully"
    fi
    if [[ "${NO_RPM}" -eq 1 ]]; then
        echo "  rpm:        skipped"
    elif command -v rpmbuild >/dev/null 2>&1; then
        echo "  rpm:        ${OUTPUT_DIR}/${RPM_NAME} (rpmbuild)"
    else
        echo "  rpm:        rpmbuild not found; skipped gracefully"
    fi
    echo "Planned artifacts:"
    echo "  ${TARBALL_PATH}"
    echo "    bin/limnium, bin/limniumd"
    if [[ "${APP_INCLUDED}" -eq 1 || ( "${WITH_APP}" -eq 1 && "${NO_APP}" -eq 0 ) ]]; then
        echo "    bin/limnium-app"
    fi
    echo "    share/doc/limnium/README.md"
    echo "    share/systemd/user/limniumd.service"
    echo "    share/man/man1/limnium*.1"
    echo "    share/bash-completion/completions/limnium, share/zsh/site-functions/_limnium, share/fish/vendor_completions.d/limnium.fish"
    echo "    SHA256SUMS"
    if [[ -n "${DEB_NAME}" && "${NO_DEB}" -eq 0 ]]; then
        echo "  ${OUTPUT_DIR}/${DEB_NAME} (when dpkg-deb is available)"
    fi
    if [[ "${NO_RPM}" -eq 0 ]]; then
        echo "  ${OUTPUT_DIR}/${RPM_NAME} (when rpmbuild is available)"
    fi
    echo "  ${CHECKSUMS_PATH}"
    echo "DRY-RUN: complete (no files written)"
    exit 0
fi

for required in "${TEMPLATE}" "${UNIT_FILE}" "${SPEC_TEMPLATE}"; do
    if [[ ! -f "${required}" ]]; then
        echo "error: missing required packaging file: ${required}" >&2
        exit 1
    fi
done
if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 is required to render the README" >&2
    exit 1
fi

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${REPO_ROOT}" log -1 --format=%ct 2>/dev/null || echo 0)}"
if ! [[ "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
    echo "error: SOURCE_DATE_EPOCH must be a Unix timestamp, got '${SOURCE_DATE_EPOCH}'" >&2
    exit 1
fi
export TZ=UTC
export LC_ALL=C
export CARGO_INCREMENTAL=0

# ------------------------------------------------------------------
# Build (host arch, release, locked)
# ------------------------------------------------------------------
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    if [[ "${ARCH}" != "${HOST_ARCH}" ]]; then
        echo "error: cross-building Linux for ${ARCH} on ${HOST_ARCH} is not configured; build on a matching host or pass --skip-build --bin-dir" >&2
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

    echo "=== Building Linux release binaries (limnium, limniumd) ==="
    "${CARGO}" build --release --locked --manifest-path "${REPO_ROOT}/Cargo.toml" \
        -p limnium-cli --bins
    if [[ "${WITH_APP}" -eq 1 ]]; then
        echo "=== Building Linux desktop app (limnium-app) ==="
        "${CARGO}" build --release --locked --manifest-path "${REPO_ROOT}/Cargo.toml" \
            -p limnium-app
    fi
fi

for bin in limnium limniumd; do
    if [[ ! -f "${BIN_DIR}/${bin}" ]]; then
        echo "error: missing Linux binary ${BIN_DIR}/${bin}" >&2
        exit 1
    fi
done
if [[ "${NO_APP}" -eq 0 && -f "${APP_BIN}" ]]; then
    APP_INCLUDED=1
elif [[ "${WITH_APP}" -eq 1 && "${NO_APP}" -eq 0 ]]; then
    echo "error: --with-app requested but ${APP_BIN} was not built" >&2
    exit 1
else
    APP_INCLUDED=0
fi

mkdir -p "${OUTPUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/limnium-linux-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE="${WORK_DIR}/${ROOT_NAME}"
mkdir -p "${STAGE}/bin" "${STAGE}/share/doc/limnium" "${STAGE}/share/systemd/user"

cp "${BIN_DIR}/limnium" "${STAGE}/bin/limnium"
cp "${BIN_DIR}/limniumd" "${STAGE}/bin/limniumd"
chmod 0755 "${STAGE}/bin/limnium" "${STAGE}/bin/limniumd"
if [[ "${APP_INCLUDED}" -eq 1 ]]; then
    cp "${APP_BIN}" "${STAGE}/bin/limnium-app"
    chmod 0755 "${STAGE}/bin/limnium-app"
fi

cp "${UNIT_FILE}" "${STAGE}/share/systemd/user/limniumd.service"
chmod 0644 "${STAGE}/share/systemd/user/limniumd.service"

python3 - "${TEMPLATE}" "${STAGE}/share/doc/limnium/README.md" \
    "${VERSION}" "${ARCH}" "${APP_INCLUDED}" <<'PY'
import sys

template, dest, version, arch, app_flag = sys.argv[1:6]
text = open(template, encoding="utf-8").read()
app = app_flag == "1"
content = (
    "    bin/limnium-app                      GPUI desktop app (Wayland/X11; client of limniumd)\n"
    if app
    else "    (the GPUI desktop app is not included in this build)\n"
)
install = (
    "    install -Dm0755 bin/limnium-app ~/.local/bin/limnium-app\n"
    "    limnium-app --self-test   # verifies limnium and limniumd next to it\n"
    if app
    else ""
)
text = text.replace("@VERSION@", version)
text = text.replace("@ARCH@", arch)
text = text.replace("@APP_CONTENT@\n", content)
text = text.replace("@APP_INSTALL@\n", install)
leftover = [
    token
    for token in ("@VERSION@", "@ARCH@", "@APP_CONTENT@", "@APP_INSTALL@")
    if token in text
]
if leftover:
    sys.exit("error: unsubstituted README token(s): " + ", ".join(leftover))
with open(dest, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
chmod 0644 "${STAGE}/share/doc/limnium/README.md"

# ------------------------------------------------------------------
# Shell completions and roff man pages come from the staged binary's
# own clap command tree (#213), so they never drift from `--help`.
# ------------------------------------------------------------------
SHELL_ASSETS=0
if "${STAGE}/bin/limnium" --version >/dev/null 2>&1; then
    mkdir -p "${STAGE}/share/man/man1" \
        "${STAGE}/share/bash-completion/completions" \
        "${STAGE}/share/zsh/site-functions" \
        "${STAGE}/share/fish/vendor_completions.d"
    "${STAGE}/bin/limnium" completions --shell bash \
        > "${STAGE}/share/bash-completion/completions/limnium"
    "${STAGE}/bin/limnium" completions --shell zsh \
        > "${STAGE}/share/zsh/site-functions/_limnium"
    "${STAGE}/bin/limnium" completions --shell fish \
        > "${STAGE}/share/fish/vendor_completions.d/limnium.fish"
    "${STAGE}/bin/limnium" man --out "${STAGE}/share/man/man1"
    chmod 0644 "${STAGE}/share/bash-completion/completions/limnium" \
        "${STAGE}/share/zsh/site-functions/_limnium" \
        "${STAGE}/share/fish/vendor_completions.d/limnium.fish" \
        "${STAGE}/share/man/man1/"*.1
    SHELL_ASSETS=1
else
    echo "warning: ${STAGE}/bin/limnium does not run here; skipping shell completions and man pages" >&2
fi

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# Inner checksums over the archive contents.
(
    cd "${STAGE}"
    find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r file; do
        printf '%s  %s\n' "$(sha256_of "${file}")" "${file}"
    done > "${STAGE}/SHA256SUMS"
)
chmod 0644 "${STAGE}/SHA256SUMS"

# Deterministic mtimes for every staged path.
if date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S' >/dev/null 2>&1; then
    STAMP="$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S')"
else
    STAMP="$(date -u -r "${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S')"
fi
TZ=UTC find "${STAGE}" -exec touch -t "${STAMP}" {} +

# ------------------------------------------------------------------
# Deterministic tarball
# ------------------------------------------------------------------
TAR_BIN="${TAR:-tar}"
GZIP_BIN="${GZIP:-gzip}"
TARBALL_TMP="${WORK_DIR}/${TARBALL_NAME}"
IS_GNU_TAR=0
if "${TAR_BIN}" --version 2>/dev/null | grep -q 'GNU tar'; then
    IS_GNU_TAR=1
fi
if [[ "${IS_GNU_TAR}" -eq 1 ]]; then
    ( cd "${WORK_DIR}" && TZ=UTC "${TAR_BIN}" \
        --format=gnu --sort=name \
        --mtime="@${SOURCE_DATE_EPOCH}" \
        --owner=0 --group=0 --numeric-owner \
        --mode='u=rwX,go=rX' \
        -cf - "${ROOT_NAME}" ) | "${GZIP_BIN}" -n -9 > "${TARBALL_TMP}"
else
    # bsdtar path (macOS local packaging tests): fixed mtimes/modes are
    # already applied above; exclude AppleDouble metadata.
    ( cd "${WORK_DIR}" && COPYFILE_DISABLE=1 TZ=UTC "${TAR_BIN}" \
        --format ustar -cf - "${ROOT_NAME}" ) | "${GZIP_BIN}" -n -9 > "${TARBALL_TMP}"
fi
mv -f "${TARBALL_TMP}" "${TARBALL_PATH}"

# ------------------------------------------------------------------
# Optional .deb (dpkg-deb only; skipped gracefully elsewhere)
# ------------------------------------------------------------------
DEB_PATH=""
if [[ "${NO_DEB}" -eq 0 && -n "${DEB_NAME}" ]] && command -v dpkg-deb >/dev/null 2>&1; then
    DEB_ROOT="${WORK_DIR}/debroot"
    mkdir -p "${DEB_ROOT}/DEBIAN" "${DEB_ROOT}/usr/bin" \
        "${DEB_ROOT}/usr/share/doc/limnium" "${DEB_ROOT}/usr/lib/systemd/user"
    cp "${STAGE}/bin/limnium" "${DEB_ROOT}/usr/bin/limnium"
    cp "${STAGE}/bin/limniumd" "${DEB_ROOT}/usr/bin/limniumd"
    chmod 0755 "${DEB_ROOT}/usr/bin/limnium" "${DEB_ROOT}/usr/bin/limniumd"
    if [[ "${APP_INCLUDED}" -eq 1 ]]; then
        cp "${STAGE}/bin/limnium-app" "${DEB_ROOT}/usr/bin/limnium-app"
        chmod 0755 "${DEB_ROOT}/usr/bin/limnium-app"
    fi
    cp "${STAGE}/share/doc/limnium/README.md" "${DEB_ROOT}/usr/share/doc/limnium/README.md"
    cp "${STAGE}/share/systemd/user/limniumd.service" \
        "${DEB_ROOT}/usr/lib/systemd/user/limniumd.service"
    chmod 0644 "${DEB_ROOT}/usr/share/doc/limnium/README.md" \
        "${DEB_ROOT}/usr/lib/systemd/user/limniumd.service"
    if [[ "${SHELL_ASSETS}" -eq 1 ]]; then
        mkdir -p "${DEB_ROOT}/usr/share/man/man1" \
            "${DEB_ROOT}/usr/share/bash-completion/completions" \
            "${DEB_ROOT}/usr/share/zsh/vendor-completions" \
            "${DEB_ROOT}/usr/share/fish/vendor_completions.d"
        cp "${STAGE}/share/man/man1/"*.1 "${DEB_ROOT}/usr/share/man/man1/"
        # Debian's zsh loads vendor completions from vendor-completions/.
        cp "${STAGE}/share/zsh/site-functions/_limnium" \
            "${DEB_ROOT}/usr/share/zsh/vendor-completions/_limnium"
        cp "${STAGE}/share/bash-completion/completions/limnium" \
            "${DEB_ROOT}/usr/share/bash-completion/completions/limnium"
        cp "${STAGE}/share/fish/vendor_completions.d/limnium.fish" \
            "${DEB_ROOT}/usr/share/fish/vendor_completions.d/limnium.fish"
        chmod 0644 "${DEB_ROOT}/usr/share/man/man1/"*.1 \
            "${DEB_ROOT}/usr/share/zsh/vendor-completions/_limnium" \
            "${DEB_ROOT}/usr/share/bash-completion/completions/limnium" \
            "${DEB_ROOT}/usr/share/fish/vendor_completions.d/limnium.fish"
    fi
    {
        echo "Package: limnium"
        echo "Version: ${VERSION}"
        echo "Architecture: ${DEB_ARCH}"
        echo "Maintainer: The Limnium Authors"
        echo "Section: utils"
        echo "Priority: optional"
        echo "Homepage: https://limnium.com"
        echo "Description: Backup and multi-tier access CLI, daemon, and desktop app"
        echo " Limnium is a backup and multi-tier access system with content-addressed"
        echo " deduplication, verified integrity, client-side encryption, and"
        echo " random-access restore. This package contains the limnium CLI, the"
        echo " limniumd daemon, the GPUI desktop app when built, and a sample"
        echo " systemd user unit."
    } > "${DEB_ROOT}/DEBIAN/control"
    chmod 0644 "${DEB_ROOT}/DEBIAN/control"
    TZ=UTC find "${DEB_ROOT}" -exec touch -t "${STAMP}" {} +
    DEB_TMP="${WORK_DIR}/${DEB_NAME}"
    if dpkg-deb --root-owner-group --build "${DEB_ROOT}" "${DEB_TMP}" >/dev/null 2>&1; then
        mv -f "${DEB_TMP}" "${OUTPUT_DIR}/${DEB_NAME}"
        DEB_PATH="${OUTPUT_DIR}/${DEB_NAME}"
        echo "built .deb: ${DEB_NAME}"
    else
        echo "warning: dpkg-deb failed; skipping .deb (tarball is complete)" >&2
        rm -f "${DEB_TMP}"
    fi
elif [[ "${NO_DEB}" -eq 0 ]]; then
    if [[ -z "${DEB_NAME}" ]]; then
        echo "note: no Debian architecture mapping for ${ARCH}; skipping .deb" >&2
    else
        echo "note: dpkg-deb not found; skipping .deb (tarball is complete)" >&2
    fi
fi

# ------------------------------------------------------------------
# Optional .rpm (rpmbuild only; skipped gracefully elsewhere)
# ------------------------------------------------------------------
RPM_PATH=""
if [[ "${NO_RPM}" -eq 0 ]] && command -v rpmbuild >/dev/null 2>&1; then
    echo "=== Building RPM ==="
    RPMBUILD_DIR="${WORK_DIR}/rpmbuild"
    RPM_OUT="${WORK_DIR}/rpmout"
    mkdir -p "${RPMBUILD_DIR}/BUILD" "${RPMBUILD_DIR}/BUILDROOT" \
        "${RPMBUILD_DIR}/RPMS" "${RPMBUILD_DIR}/SOURCES" \
        "${RPMBUILD_DIR}/SPECS" "${RPMBUILD_DIR}/SRPMS" "${RPM_OUT}"
    cp "${STAGE}/bin/limnium" "${RPMBUILD_DIR}/SOURCES/limnium"
    cp "${STAGE}/bin/limniumd" "${RPMBUILD_DIR}/SOURCES/limniumd"
    if [[ "${APP_INCLUDED}" -eq 1 ]]; then
        cp "${STAGE}/bin/limnium-app" "${RPMBUILD_DIR}/SOURCES/limnium-app"
    fi
    cp "${STAGE}/share/doc/limnium/README.md" "${RPMBUILD_DIR}/SOURCES/README.md"
    cp "${STAGE}/share/systemd/user/limniumd.service" \
        "${RPMBUILD_DIR}/SOURCES/limniumd.service"
    if [[ "${SHELL_ASSETS}" -eq 1 ]]; then
        mkdir -p "${RPMBUILD_DIR}/SOURCES/man"
        cp "${STAGE}/share/man/man1/"*.1 "${RPMBUILD_DIR}/SOURCES/man/"
        cp "${STAGE}/share/bash-completion/completions/limnium" "${RPMBUILD_DIR}/SOURCES/limnium.bash"
        cp "${STAGE}/share/zsh/site-functions/_limnium" "${RPMBUILD_DIR}/SOURCES/limnium.zsh"
        cp "${STAGE}/share/fish/vendor_completions.d/limnium.fish" "${RPMBUILD_DIR}/SOURCES/limnium.fish"
    fi
    if python3 - "${SPEC_TEMPLATE}" "${RPMBUILD_DIR}/SPECS/limnium.spec" \
        "${VERSION}" "${ARCH}" "${APP_INCLUDED}" "${SHELL_ASSETS}" <<'PY'
import sys

template, dest, version, arch, app_flag, shell_flag = sys.argv[1:7]
text = open(template, encoding="utf-8").read()
app = app_flag == "1"
shell_assets = shell_flag == "1"
shell_install = (
    "install -d %{buildroot}/usr/share/man/man1\n"
    "install -m 0644 %{_sourcedir}/man/*.1 %{buildroot}/usr/share/man/man1/\n"
    "install -D -m 0644 %{_sourcedir}/limnium.bash %{buildroot}/usr/share/bash-completion/completions/limnium\n"
    "install -D -m 0644 %{_sourcedir}/limnium.zsh %{buildroot}/usr/share/zsh/site-functions/_limnium\n"
    "install -D -m 0644 %{_sourcedir}/limnium.fish %{buildroot}/usr/share/fish/vendor_completions.d/limnium.fish\n"
    if shell_assets
    else ""
)
shell_files = (
    "/usr/share/man/man1/limnium*.1*\n"
    "/usr/share/bash-completion/completions/limnium\n"
    "/usr/share/zsh/site-functions/_limnium\n"
    "/usr/share/fish/vendor_completions.d/limnium.fish\n"
    if shell_assets
    else ""
)
install = (
    "install -D -m 0755 %{_sourcedir}/limnium-app %{buildroot}/usr/bin/limnium-app\n"
    if app
    else ""
)
files = "/usr/bin/limnium-app\n" if app else ""
text = text.replace("@VERSION@", version).replace("@ARCH@", arch)
text = text.replace("@APP_INSTALL@\n", install).replace("@APP_FILES@\n", files)
text = text.replace("@SHELL_INSTALL@\n", shell_install).replace("@SHELL_FILES@\n", shell_files)
leftover = [
    token
    for token in (
        "@VERSION@", "@ARCH@", "@APP_INSTALL@", "@APP_FILES@",
        "@SHELL_INSTALL@", "@SHELL_FILES@",
    )
    if token in text
]
if leftover:
    sys.exit("error: unsubstituted RPM spec token(s): " + ", ".join(leftover))
with open(dest, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
    then
        RPM_LOG="${WORK_DIR}/rpmbuild.log"
        if rpmbuild -bb \
            --define "_topdir ${RPMBUILD_DIR}" \
            --define "_rpmdir ${RPM_OUT}" \
            --define "_build_id_links none" \
            --target "${ARCH}" \
            "${RPMBUILD_DIR}/SPECS/limnium.spec" >"${RPM_LOG}" 2>&1; then
            RPM_BUILT="$(find "${RPM_OUT}" -type f -name '*.rpm' | LC_ALL=C sort | head -n 1)"
            if [[ -n "${RPM_BUILT}" ]]; then
                mv -f "${RPM_BUILT}" "${OUTPUT_DIR}/${RPM_NAME}"
                RPM_PATH="${OUTPUT_DIR}/${RPM_NAME}"
                echo "built .rpm: ${RPM_NAME}"
            else
                echo "warning: rpmbuild produced no .rpm; skipping .rpm (tarball is complete)" >&2
            fi
        else
            echo "warning: rpmbuild failed; skipping .rpm (tarball is complete)" >&2
            tail -n 10 "${RPM_LOG}" >&2 || true
        fi
    else
        echo "warning: RPM spec template rendering failed; skipping .rpm (tarball is complete)" >&2
    fi
elif [[ "${NO_RPM}" -eq 0 ]]; then
    echo "note: rpmbuild not found; skipping .rpm (tarball is complete)" >&2
fi

# ------------------------------------------------------------------
# Outer checksums
# ------------------------------------------------------------------
CHECKSUM_TMP="${WORK_DIR}/checksums.txt"
: > "${CHECKSUM_TMP}"
printf '%s  %s\n' "$(sha256_of "${TARBALL_PATH}")" "${TARBALL_NAME}" >> "${CHECKSUM_TMP}"
if [[ -n "${DEB_PATH}" ]]; then
    printf '%s  %s\n' "$(sha256_of "${DEB_PATH}")" "${DEB_NAME}" >> "${CHECKSUM_TMP}"
fi
if [[ -n "${RPM_PATH}" ]]; then
    printf '%s  %s\n' "$(sha256_of "${RPM_PATH}")" "${RPM_NAME}" >> "${CHECKSUM_TMP}"
fi
mv -f "${CHECKSUM_TMP}" "${CHECKSUMS_PATH}"

echo "=== Linux package complete ==="
echo "  tarball:   ${TARBALL_PATH}"
if [[ -n "${DEB_PATH}" ]]; then
    echo "  deb:       ${DEB_PATH}"
fi
if [[ -n "${RPM_PATH}" ]]; then
    echo "  rpm:       ${RPM_PATH}"
fi
echo "  checksums: ${CHECKSUMS_PATH}"
echo "  app:       $(if [[ "${APP_INCLUDED}" -eq 1 ]]; then echo "included (limnium-app)"; else echo "not included"; fi)"
cat "${CHECKSUMS_PATH}"
