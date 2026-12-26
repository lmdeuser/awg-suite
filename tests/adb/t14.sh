#!/usr/bin/env bash
# T14: mock app op + dumpsys location shows gps, network, fused all reflecting mock target (SPEC 12, 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T14: no device attached"; exit 2; }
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
g_res="$(await_ctrl geo || true)"
[ -n "$g_res" ] || { echo "FAIL T14 ($TRUST_LABEL): missing geo set response" >&2; exit 1; }
sleep 0.5
loc_dump="$(adb_run shell dumpsys location | tr -d '\r' || true)"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$g_res" "$loc_dump" "$TRUST_LABEL" <<'PY'
import json, re, sys
g, dump, trust = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3]
if not g.get("ok") or not g.get("geo_active"):
    print(f"FAIL T14 ({trust}): geo set failed: {g}", file=sys.stderr); sys.exit(1)
found = []
for prov in ("gps", "network", "fused"):
    if re.search(rf"Location\[{prov}\s+52\.\d+,\s*4\.\d+", dump):
        found.append(prov)
if len(found) < 3:
    print(f"FAIL T14 ({trust}): expected 3 mock providers near 52.x,4.x, found={found}", file=sys.stderr); sys.exit(1)
print(f"PASS T14 ({trust}): 3-provider mock active providers={found}")
PY
