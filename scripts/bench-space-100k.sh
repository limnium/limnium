#!/usr/bin/env bash
# scripts/bench-space-100k.sh
#
# Opt-in 100k-file space/duplicates benchmark harness (#95, #96, #110,
# #111). Creates a deterministic synthetic tree in a fresh temp
# directory, times the release `limnium space scan` and (optionally)
# `limnium duplicates scan`, prints the documented latency budgets, and
# removes ONLY its own temp directory on exit.
#
# Usage:
#   scripts/bench-space-100k.sh [options]
#
# Options:
#   --files N      Synthetic file count (default: 100000; minimum 100)
#   --duplicates   Also run `limnium duplicates scan` over the tree
#   --debug        Build/use the debug binary instead of release
#   --no-build     Use the existing binary (target/... or --bin PATH)
#   --bin PATH     Explicit limnium binary path
#   --keep         Keep the temp tree and print its path
#   --strict       Exit 1 when a measured latency exceeds its budget
#   -h, --help     Show this help
#
# This script is intentionally not part of default CI: the 100k-file
# tree is heavy (~0.35 GB of temp disk, tens of seconds to create).
# Budgets are documented in docs/space-duplicates.md ("100k-file
# benchmark").

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

FILES=100000
RUN_DUPLICATES=0
PROFILE="release"
DO_BUILD=1
BIN=""
KEEP=0
STRICT=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --files)
            [[ $# -ge 2 ]] || { echo "error: --files needs a value" >&2; exit 2; }
            FILES="$2"; shift 2 ;;
        --duplicates) RUN_DUPLICATES=1; shift ;;
        --debug) PROFILE="debug"; shift ;;
        --no-build) DO_BUILD=0; shift ;;
        --bin)
            [[ $# -ge 2 ]] || { echo "error: --bin needs a value" >&2; exit 2; }
            BIN="$2"; DO_BUILD=0; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --strict) STRICT=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$FILES" in
    ''|*[!0-9]*) echo "error: --files must be a positive integer" >&2; exit 2 ;;
esac
if [[ "$FILES" -lt 100 ]]; then
    echo "error: --files must be at least 100" >&2
    exit 2
fi

# Documented per-format / per-command budgets (milliseconds).
BUDGET_SPACE_TEXT_MS=8000
BUDGET_SPACE_BINARY_MS=4000
BUDGET_SPACE_LARGE_MS=4000
BUDGET_SPACE_IMAGES_MS=2000
BUDGET_SPACE_JSON_MS=15000
BUDGET_SPACE_CLI_TEXT_MS=15000
BUDGET_DUPLICATES_MS=180000
BUDGET_IMAGE_FORMAT_MS=5000

if [[ -z "$BIN" ]]; then
    if [[ "$PROFILE" == "release" ]]; then
        BIN="${REPO_ROOT}/target/release/limnium"
    else
        BIN="${REPO_ROOT}/target/debug/limnium"
    fi
fi

if [[ "$DO_BUILD" -eq 1 ]]; then
    echo "building limnium-cli (${PROFILE})..."
    if [[ "$PROFILE" == "release" ]]; then
        ( cd "$REPO_ROOT" && cargo build --locked --release -p limnium-cli --bin limnium )
    else
        ( cd "$REPO_ROOT" && cargo build --locked -p limnium-cli --bin limnium )
    fi
fi

if [[ ! -x "$BIN" ]]; then
    echo "error: limnium binary not found or not executable: $BIN" >&2
    exit 1
fi

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
[[ -n "$TMP_BASE" ]] || TMP_BASE="/"
WORK="$(mktemp -d "${TMP_BASE}/limnium-bench-space-100k.XXXXXX")"

cleanup() {
    local status=$?
    trap - EXIT
    if [[ "$KEEP" -eq 1 ]]; then
        echo "kept synthetic tree: ${WORK}"
    else
        # Remove ONLY the directory this script created with mktemp.
        case "$WORK" in
            "${TMP_BASE}/limnium-bench-space-100k."*)
                if [[ -n "$WORK" && -d "$WORK" ]]; then
                    rm -rf -- "$WORK"
                fi
                ;;
            *)
                echo "warning: refusing to remove unexpected path: ${WORK}" >&2
                ;;
        esac
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

ROOT="${WORK}/tree"
TEXT_DIR="${ROOT}/text"
BINARY_DIR="${ROOT}/binary"
LARGE_DIR="${ROOT}/large"
IMAGE_DIR="${ROOT}/images"
VAULT_DIR="${WORK}/vault"
FIXTURES="${REPO_ROOT}/limnium-core/tests/fixtures/perceptual"

IMAGES=$((FILES / 250))
if [[ "$IMAGES" -lt 4 ]]; then
    IMAGES=4
fi
LARGE=$((FILES * 4 / 100))
BINARY=$((FILES * 15 / 100))
TEXT=$((FILES - LARGE - BINARY - IMAGES))
if [[ "$TEXT" -lt 0 ]]; then
    TEXT=0
fi

echo "== Limnium 100k-file space benchmark =="
echo "files: ${FILES} (text=${TEXT} binary=${BINARY} large=${LARGE} images=${IMAGES})"
echo "binary: ${BIN}"
echo "temp tree: ${ROOT}"

GEN_START=$SECONDS

mkdir -p "$TEXT_DIR" "$BINARY_DIR" "$LARGE_DIR" "$IMAGE_DIR"

d=0
while [[ "$d" -lt 50 ]]; do
    printf -v sub '%s/d%02d' "$TEXT_DIR" "$d"
    mkdir -p "$sub"
    printf -v sub '%s/d%02d' "$BINARY_DIR" "$d"
    mkdir -p "$sub"
    d=$((d + 1))
done
d=0
while [[ "$d" -lt 20 ]]; do
    printf -v sub '%s/d%02d' "$LARGE_DIR" "$d"
    mkdir -p "$sub"
    d=$((d + 1))
done

# Deterministic payloads: spaces plus a per-file header. Large files
# stay below the 64 KiB FastCDC minimum so each is one unique chunk
# (deterministic exact duplicates, no accidental near set). awk writes
# the 100k files faster than a per-file bash loop.
awk -v text_dir="$TEXT_DIR" -v binary_dir="$BINARY_DIR" -v large_dir="$LARGE_DIR" \
    -v text="$TEXT" -v binary="$BINARY" -v large="$LARGE" '
BEGIN {
    text_body = sprintf("%*s", 480, "")
    binary_body = sprintf("%*s", 4096, "")
    large_body = sprintf("%*s", 61440, "")
    for (i = 0; i < text; i++) {
        f = sprintf("%s/d%02d/f%06d.txt", text_dir, i % 50, i)
        if (i % 500 == 0) {
            # Every 500th file shares content within a 10-group
            # rotation: deterministic exact-duplicate clusters.
            printf "dup-%04d\n%s", int(i / 500) % 10, text_body > f
        } else {
            printf "text-%07d\n%s", i, text_body > f
        }
        close(f)
    }
    for (i = 0; i < binary; i++) {
        f = sprintf("%s/d%02d/f%06d.bin", binary_dir, i % 50, i)
        if (i % 500 == 0) {
            printf "dup-%04d\n%s", int(i / 500) % 10, binary_body > f
        } else {
            printf "bin-%07d\n%s", i, binary_body > f
        }
        close(f)
    }
    for (i = 0; i < large; i++) {
        f = sprintf("%s/d%02d/f%06d.bin", large_dir, i % 20, i)
        printf "large-%06d\n%s", i, large_body > f
        close(f)
    }
}'

if [[ -f "${FIXTURES}/gradient-64.png" && -f "${FIXTURES}/gradient-64.jpg" \
    && -f "${FIXTURES}/gradient-64.webp" && -f "${FIXTURES}/gradient-48.gif" ]]; then
    mkdir -p "$IMAGE_DIR/png" "$IMAGE_DIR/jpg" "$IMAGE_DIR/webp" "$IMAGE_DIR/gif"
    i=0
    while [[ "$i" -lt "$IMAGES" ]]; do
        case $((i % 4)) in
            0) ext="png"; src="${FIXTURES}/gradient-64.png" ;;
            1) ext="jpg"; src="${FIXTURES}/gradient-64.jpg" ;;
            2) ext="webp"; src="${FIXTURES}/gradient-64.webp" ;;
            *) ext="gif"; src="${FIXTURES}/gradient-48.gif" ;;
        esac
        printf -v name '%s/%s/f%06d.%s' "$IMAGE_DIR" "$ext" "$i" "$ext"
        cp "$src" "$name"
        i=$((i + 1))
    done
    HAVE_IMAGES=1
else
    HAVE_IMAGES=0
    echo "warning: image fixtures missing under ${FIXTURES}; skipping image files" >&2
fi

GEN_SECONDS=$((SECONDS - GEN_START))
echo "generated tree in ${GEN_SECONDS}s"

OVER_BUDGET=0

run_budget() {
    local label="$1"
    local budget_ms="$2"
    shift 2
    local out_file="${WORK}/bench-out.txt"
    local err_file="${WORK}/bench-err.txt"
    local time_file="${WORK}/bench-time.txt"
    local status seconds ms verdict
    set +e
    { TIMEFORMAT='%R'; time "$@" >"$out_file" 2>"$err_file"; } 2>"$time_file"
    status=$?
    set -e
    if [[ "$status" -ne 0 ]]; then
        echo "FAIL  ${label}: exit ${status}" >&2
        if [[ -s "$err_file" ]]; then
            sed -n '1,20p' "$err_file" >&2
        fi
        exit "$status"
    fi
    seconds="$(cat "$time_file")"
    ms="$(awk -v s="$seconds" 'BEGIN { printf "%.0f", s * 1000 }')"
    if [[ "$ms" -le "$budget_ms" ]]; then
        verdict="PASS"
    else
        verdict="OVER"
        OVER_BUDGET=1
    fi
    printf '%-36s %10s ms  budget %8s ms  %s\n' "$label" "$ms" "$budget_ms" "$verdict"
}

echo ""
echo "== space scan per-format budgets =="
run_budget "space scan text (${TEXT} files)" "$BUDGET_SPACE_TEXT_MS" \
    "$BIN" --json --vault "$VAULT_DIR" space scan "$TEXT_DIR" --summary-depth 1 --top 5
run_budget "space scan binary (${BINARY} files)" "$BUDGET_SPACE_BINARY_MS" \
    "$BIN" --json --vault "$VAULT_DIR" space scan "$BINARY_DIR" --summary-depth 1 --top 5
run_budget "space scan large (${LARGE} files)" "$BUDGET_SPACE_LARGE_MS" \
    "$BIN" --json --vault "$VAULT_DIR" space scan "$LARGE_DIR" --summary-depth 1 --top 5
run_budget "space scan images (${IMAGES} files)" "$BUDGET_SPACE_IMAGES_MS" \
    "$BIN" --json --vault "$VAULT_DIR" space scan "$IMAGE_DIR" --summary-depth 1 --top 5

echo ""
echo "== whole-tree budgets =="
run_budget "space scan whole tree --json" "$BUDGET_SPACE_JSON_MS" \
    "$BIN" --json --vault "$VAULT_DIR" space scan "$ROOT" --summary-depth 2 --top 20
run_budget "space scan whole tree (text)" "$BUDGET_SPACE_CLI_TEXT_MS" \
    "$BIN" --vault "$VAULT_DIR" space scan "$ROOT" --summary-depth 2 --top 20

if [[ "$RUN_DUPLICATES" -eq 1 ]]; then
    run_budget "duplicates scan whole tree" "$BUDGET_DUPLICATES_MS" \
        "$BIN" --json --vault "$VAULT_DIR" duplicates scan --path "$ROOT" \
        --perceptual-distance 24
    if [[ "$HAVE_IMAGES" -eq 1 ]]; then
        echo ""
        echo "== perceptual image-format budgets =="
        for fmt in png jpg webp gif; do
            run_budget "duplicates scan images/${fmt}" "$BUDGET_IMAGE_FORMAT_MS" \
                "$BIN" --json --vault "$VAULT_DIR" duplicates scan \
                --path "$IMAGE_DIR/${fmt}" --perceptual-distance 24
        done
    fi
fi

echo ""
if [[ "$OVER_BUDGET" -ne 0 ]]; then
    echo "result: OVER BUDGET (see rows above)"
    if [[ "$STRICT" -eq 1 ]]; then
        exit 1
    fi
else
    echo "result: all measured runs within budget"
fi
