#!/usr/bin/env bash
# scripts/ci-release-dry-run.sh
#
# End-to-end release dry-run without any Apple secrets: runs the plan,
# packages an unsigned (ad-hoc) app + DMG via release-macos.sh, runs the
# preflight audit and verifies SHA256SUMS. Used by the PR dry-run workflow.
#
# Environment:
#   CI_DRY_RUN_OUT        Output directory (default: a fresh temp dir)
#   CI_RELEASE_HOST_ONLY  Set to 1 to build only the host arch (fast local run);
#                         default packages the universal binary.
#
# Usage: ./scripts/ci-release-dry-run.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${CI_DRY_RUN_OUT:-}" ]]; then
    OUT_ROOT="${CI_DRY_RUN_OUT}"
    mkdir -p "${OUT_ROOT}"
else
    OUT_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/limnium-ci-dry-run.XXXXXX")"
fi
DIST="${OUT_ROOT}/dist"
BUILD="${OUT_ROOT}/build"
mkdir -p "${DIST}" "${BUILD}"

# Never pick up Apple credentials or a branch name as a release tag.
unset SIGNING_IDENTITY DEVELOPMENT_TEAM ASC_API_KEY_P8 ASC_API_KEY_ID ASC_ISSUER_ID \
    REQUIRE_SIGNING RELEASE_TAG GITHUB_REF_NAME || true

HOST_ONLY="${CI_RELEASE_HOST_ONLY:-0}"

echo "=== 1/3 Release plan (dry-run) ==="
"${SCRIPT_DIR}/release-macos.sh" --dry-run --output "${DIST}" --build-dir "${BUILD}"

echo "=== 2/3 Unsigned package + DMG + preflight (no Apple secrets) ==="
if [[ "${HOST_ONLY}" == "1" ]]; then
    "${SCRIPT_DIR}/release-macos.sh" --ad-hoc --host-only --output "${DIST}" --build-dir "${BUILD}"
else
    "${SCRIPT_DIR}/release-macos.sh" --ad-hoc --output "${DIST}" --build-dir "${BUILD}"
fi

echo "=== 3/3 Artifact verification ==="
( cd "${DIST}" && shasum -a 256 -c SHA256SUMS )
if [[ "${HOST_ONLY}" == "1" ]]; then
    "${SCRIPT_DIR}/release-preflight.sh" "${BUILD}/Limnium.app"
else
    "${SCRIPT_DIR}/release-preflight.sh" "${BUILD}/Limnium.app" --require-universal
fi

echo "=== CI release dry-run complete: ${OUT_ROOT} ==="
ls -lh "${DIST}"
