#!/usr/bin/env bash
# T36: Doze BOOTTIME jump, fail-closed stale teardown, and 0 -> 1s -> 0 keepalive restore.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T36: no device attached"; exit 2; }

cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

wait_service_up() {
    local i line=""
    for i in $(seq 1 15); do
        adb_run logcat -c >/dev/null 2>&1 || true
        adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd status >/dev/null 2>&1 || true
        sleep 0.3
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"status"' | tail -n1 || true)"
        if printf '%s\n' "$line" | grep -q '"tunnel_active":true'; then
            return 0
        fi
    done
    echo "FAIL T36: AwgVpnService TUN did not reach tunnel_active=true (last=${line:-empty})" >&2
    return 1
}

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-start \
    --ez compact_cache false --ez disable_ipv6 true >/dev/null
wait_service_up

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd awg-watchdog-test >/dev/null

wd_line=""
for _ in $(seq 1 20); do
    wd_line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"awg-watchdog-test"' | tail -n1 || true)"
    [ -n "$wd_line" ] && break
    sleep 0.2
done

[ -n "$wd_line" ] || { echo "FAIL T36: missing awg-watchdog-test output" >&2; exit 1; }
payload="${wd_line#*AWGCTRL*: }"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$payload" <<'PY'
import json, sys
obj = json.loads(sys.argv[1])
ok = (
    obj.get("ok") is True
    and obj.get("doze_survived") is True
    and obj.get("stale_teardown") is True
    and obj.get("keepalive_restored") is True
    and int(obj.get("protected_fds", 0)) >= 1
)
if not ok:
    print(f"FAIL T36: {sys.argv[1]}", file=sys.stderr)
    sys.exit(1)
PY

echo "PASS T36: $payload"
