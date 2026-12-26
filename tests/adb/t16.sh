#!/usr/bin/env bash
# T16: geo overlay stop unregisters all test providers cleanly (SPEC 12, 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T16: no device attached"; exit 2; }
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd geo --es op stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 40); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done; return 1
}
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd geo --es op set --es country NL --es mode warn >/dev/null
set_res="$(await_ctrl geo || true)"
[ -n "$set_res" ] || { echo "FAIL T16 ($TRUST_LABEL): missing geo set response" >&2; exit 1; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd geo --es op stop >/dev/null
s_res="$(await_ctrl geo || true)"
[ -n "$s_res" ] || { echo "FAIL T16 ($TRUST_LABEL): missing geo stop response" >&2; exit 1; }
loc_dump="$(adb_run shell dumpsys location | tr -d '\r' || true)"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$set_res" "$s_res" "$loc_dump" "$TRUST_LABEL" <<'PY'
import json, re, sys
st, sp, dump, trust = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3], sys.argv[4]
if not st.get("ok") or st.get("geo_active") is not True:
    print(f"FAIL T16 ({trust}): geo set failed before stop: {st}", file=sys.stderr); sys.exit(1)
if not sp.get("ok") or sp.get("geo_active") is not False or sp.get("reason") != "stopped":
    print(f"FAIL T16 ({trust}): overlay stop failed: {sp}", file=sys.stderr); sys.exit(1)
if re.search(r"TestLocationProvider|mock provider.*dev\.awg\.suite", dump, re.IGNORECASE):
    print(f"FAIL T16 ({trust}): mock test provider still registered in dumpsys location", file=sys.stderr); sys.exit(1)
print(f"PASS T16 ({trust}): geo_active=false test_providers_removed=true")
PY
