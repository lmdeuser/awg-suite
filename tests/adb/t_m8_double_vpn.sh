#!/usr/bin/env bash
# M8-002: Verify 2-hop chained Double VPN (inner MTU 1200, MSS 1160, distinct keys, protected outer socket) on device.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T_M8_DOUBLE_VPN: no device attached"; exit 2; }
await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 50); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done; return 1
}
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd m8-double-vpn-self-test >/dev/null
res="$(await_ctrl m8-double-vpn-self-test || true)"
[ -n "$res" ] || { echo "FAIL T_M8_DOUBLE_VPN ($TRUST_LABEL): missing ctrl response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$res" "$TRUST_LABEL" <<'PY'
import json, sys
r, trust = json.loads(sys.argv[1]), sys.argv[2]
errs = []
if not r.get("ok"): errs.append("ok!=true")
if not r.get("plan_ok"): errs.append("plan_ok!=true")
if int(r.get("hop1_mtu", 0)) != 1280 or int(r.get("inner_mtu", 0)) != 1200 or int(r.get("inner_mss", 0)) != 1160:
    errs.append(f"mtu/mss mismatch: {r}")
if int(r.get("chained_packets", 0)) < 1 or int(r.get("protected_fds", 0)) < 1 or not r.get("dual_keys_distinct"):
    errs.append(f"chaining/protect/keys failed: {r}")
if errs:
    print(f"FAIL T_M8_DOUBLE_VPN ({trust}): {', '.join(errs)} | {r}", file=sys.stderr); sys.exit(1)
print(f"PASS T_M8_DOUBLE_VPN ({trust}): hop1_mtu=1280 inner_mtu=1200 inner_mss=1160 chained={r['chained_packets']} protected_fds={r['protected_fds']}")
PY
