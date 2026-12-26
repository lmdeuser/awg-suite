#!/usr/bin/env bash
# T20: tether_mode=full reports NA on non-root locked devices or verifies full root tier (SPEC 8.5, 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T20: no device attached"; exit 2; }

cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
        --es cmd tether-mode --es mode off >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 40); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done
    return 1
}

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-mode --es mode full >/dev/null
_="$(await_ctrl tether-mode || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-status >/dev/null
st_res="$(await_ctrl tether-status || true)"
[ -n "$st_res" ] || { echo "FAIL T20 ($TRUST_LABEL): missing tether-status response" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$st_res" "$TRUST_LABEL" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
trust = sys.argv[2]
if st.get("mode") != "full":
    print(f"FAIL T20 ({trust}): expected mode=full, got {st}", file=sys.stderr)
    sys.exit(1)
if not st.get("root_available"):
    if st.get("status") != "na":
        print(f"FAIL T20 ({trust}): non-root device must report status=na, got {st}", file=sys.stderr)
        sys.exit(1)
    print(f"NA T20 ({trust}): non-root locked device reports status=na root_available=false")
    sys.exit(2)
if st.get("status") not in ("full", "full-offload-risk"):
    print(f"FAIL T20 ({trust}): rooted device full tier not active: {st}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T20 ({trust}): status={st['status']} root_available=true")
PY
