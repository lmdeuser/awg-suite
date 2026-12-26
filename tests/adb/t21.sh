#!/usr/bin/env bash
# T21: lockdown + tether matrix reports lockdown_enabled and kill_switch explicitly (SPEC 8.5, 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T21: no device attached"; exit 2; }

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

lock_val="$(adb_run shell settings get secure always_on_vpn_lockdown | tr -d '\r\n')"
app_val="$(adb_run shell settings get secure always_on_vpn_app | tr -d '\r\n')"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-mode --es mode dns >/dev/null
_="$(await_ctrl tether-mode || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-status --ez kill_switch false >/dev/null
st_no_ks="$(await_ctrl tether-status || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-status --ez kill_switch true >/dev/null
st_ks="$(await_ctrl tether-status || true)"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$st_no_ks" "$st_ks" "$lock_val" "$app_val" "$PKG" "$TRUST_LABEL" <<'PY'
import json, sys
s0 = json.loads(sys.argv[1])
s1 = json.loads(sys.argv[2])
want_lock = (sys.argv[3] == "1" and sys.argv[4] == sys.argv[5])
trust = sys.argv[6]
errs = []
if s0.get("lockdown_enabled") != want_lock:
    errs.append(f"lockdown_enabled={s0.get('lockdown_enabled')} want={want_lock}")
if s0.get("kill_switch") is not False or s0.get("clients_keep_internet_under_lockdown") is not True:
    errs.append(f"dns without kill_switch mismatch: {s0}")
if s1.get("kill_switch") is not True or s1.get("clients_keep_internet_under_lockdown") is not False:
    errs.append(f"dns with kill_switch mismatch: {s1}")
if errs:
    print(f"FAIL T21 ({trust}): {'; '.join(errs)}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T21 ({trust}): lockdown={s0['lockdown_enabled']} dns_keep_net=true ks_drop_net=true")
PY
