#!/usr/bin/env bash
# T17: consistency enforce with mismatched TZ refuses activation with reason (SPEC 12.5, 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T17: no device attached"; exit 2; }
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
    --es cmd geo --es op set --es country DE --es mode enforce --ef tz_offset 9.0 --es locale ja-JP >/dev/null
res="$(await_ctrl geo || true)"
[ -n "$res" ] || { echo "FAIL T17 ($TRUST_LABEL): missing geo enforce response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$res" "$TRUST_LABEL" <<'PY'
import json, sys
r, trust = json.loads(sys.argv[1]), sys.argv[2]
if r.get("ok") is not False or r.get("geo_active") is not False or r.get("consistency_ok") is not False:
    print(f"FAIL T17 ({trust}): enforce mismatch was not refused: {r}", file=sys.stderr); sys.exit(1)
if "timezone_solar_delta" not in str(r.get("reason", "")):
    print(f"FAIL T17 ({trust}): missing timezone_solar_delta reason: {r}", file=sys.stderr); sys.exit(1)
print(f"PASS T17 ({trust}): enforce refused mismatched TZ reason={r['reason']}")
PY
