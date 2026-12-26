#!/usr/bin/env bash
# T8: audit reports healthy=true, 0 errors, no drift (SPEC 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T8: no device attached"; exit 2; }
await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 40); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done; return 1
}
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd audit >/dev/null
res="$(await_ctrl audit || true)"
[ -n "$res" ] || { echo "FAIL T8 ($TRUST_LABEL): missing audit response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$res" "$TRUST_LABEL" <<'PY'
import json, sys
a, trust = json.loads(sys.argv[1]), sys.argv[2]
errs = a.get("errors") or []
ru = int((a.get("checks") or {}).get("ru_intervals", 0))
if not a.get("ok") or a.get("healthy") is not True or errs or ru < 1000:
    print(f"FAIL T8 ({trust}): audit unhealthy: {a}", file=sys.stderr); sys.exit(1)
print(f"PASS T8 ({trust}): healthy=true errors=0 ru_intervals={ru}")
PY
