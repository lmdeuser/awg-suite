#!/usr/bin/env bash
# T28: Verify release APK size delta (AWG_ENABLE_RESOLVER=ON vs OFF) <= 6.5 MB (6815744 bytes).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
AWG_BUILD_ROOT="${AWG_BUILD_ROOT:-/var/tmp/awg-suite-gradle}"
REL_APK="$AWG_BUILD_ROOT/build/app/outputs/apk/release/app-release-unsigned.apk"
REL_APK_FALLBACK="$ROOT/app/app/build/outputs/apk/release/app-release-unsigned.apk"
resolve_rel_apk() {
    if [ -f "$REL_APK" ]; then
        printf '%s\n' "$REL_APK"
    else
        printf '%s\n' "$REL_APK_FALLBACK"
    fi
}
MAX_DELTA=6815744
NO_BUILD="${T28_NO_BUILD:-0}"
BASE_APK=""; CURR_APK=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-build) NO_BUILD=1; shift ;;
        --baseline-apk) BASE_APK="${2:?missing --baseline-apk}"; shift 2 ;;
        --current-apk) CURR_APK="${2:?missing --current-apk}"; shift 2 ;;
        *) echo "usage: $0 [--no-build] [--baseline-apk PATH] [--current-apk PATH]" >&2; exit 1 ;;
    esac
done

BASE_BYTES="${T28_BASELINE_BYTES:-}"
CURR_BYTES="${T28_CURRENT_BYTES:-}"
[ -n "$BASE_APK" ] && BASE_BYTES="$(stat -c%s "$BASE_APK")"
[ -n "$CURR_APK" ] && CURR_BYTES="$(stat -c%s "$CURR_APK")"

if [ "$NO_BUILD" -eq 0 ] && { [ -z "$BASE_BYTES" ] || [ -z "$CURR_BYTES" ]; }; then
    TMP="$(mktemp -d /var/tmp/awg-suite-t28.XXXXXX)"
    trap 'rm -rf -- "$TMP"' EXIT INT TERM
    run_gradle_rel() {
        LC_ALL=C TMPDIR="$TMP" GOTMPDIR="$TMP" PYTHONDONTWRITEBYTECODE=1 \
            AWG_CMAKE_VERSION="${AWG_CMAKE_VERSION:-4.3.6}" \
            gradle -p "$ROOT/app" --project-cache-dir "$AWG_BUILD_ROOT/project-cache" \
            "-PAWG_ENABLE_RESOLVER=$1" :app:assembleRelease --offline --console=plain >/dev/null
    }
    if [ -z "$BASE_BYTES" ]; then
        run_gradle_rel OFF
        BASE_BYTES="$(stat -c%s "$(resolve_rel_apk)")"
    fi
    run_gradle_rel ON
    CURR_BYTES="$(stat -c%s "$(resolve_rel_apk)")"
elif [ -z "$CURR_BYTES" ]; then
    curr_rel="$(resolve_rel_apk)"
    [ -f "$curr_rel" ] && CURR_BYTES="$(stat -c%s "$curr_rel")"
fi

[ -n "$BASE_BYTES" ] && [ -n "$CURR_BYTES" ] || { echo "FAIL T28: missing baseline ($BASE_BYTES) or current ($CURR_BYTES) APK bytes" >&2; exit 1; }
DELTA=$((CURR_BYTES - BASE_BYTES))
echo "T28_BASELINE_BYTES=$BASE_BYTES"
echo "T28_CURRENT_BYTES=$CURR_BYTES"
echo "T28_DELTA_BYTES=$DELTA"

if [ "$DELTA" -lt 0 ] || [ "$DELTA" -gt "$MAX_DELTA" ]; then
    echo "FAIL T28: delta=${DELTA} bytes outside [0, ${MAX_DELTA}]" >&2
    exit 1
fi
echo "PASS T28: delta=${DELTA} bytes <= ${MAX_DELTA} bytes (baseline=${BASE_BYTES}, current=${CURR_BYTES})"
