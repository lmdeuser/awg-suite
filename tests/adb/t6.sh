#!/usr/bin/env bash
# T6: global IPv6 addresses on active tunnel interface == 0 (SPEC 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T6: no device attached"; exit 2; }
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-start --es split_mode ru-bypass >/dev/null
active=0
for _ in $(seq 1 20); do
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd netstack-stats >/dev/null 2>&1 || true
    sleep 0.25
    st="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"netstack-stats"' | tail -n1 || true)"
    if printf '%s\n' "$st" | grep -q '"active":true'; then active=1; break; fi
done
[ "$active" -eq 1 ] || { echo "FAIL T6 ($TRUST_LABEL): tunnel netstack did not reach active=true" >&2; exit 1; }
raw_v6="$(adb_run shell "ip -6 addr show 2>/dev/null || true" | tr -d '\r')"
has_tun="$(printf '%s\n' "$raw_v6" | grep -cE '^[0-9]+:[[:space:]]+tun[0-9]+' || true)"
if [ "$has_tun" -lt 1 ]; then
    echo "FAIL T6 ($TRUST_LABEL): no active tun* interface found in ip -6 addr show" >&2
    exit 1
fi
v6_out="$(printf '%s\n' "$raw_v6" | awk '/^[0-9]+:[[:space:]]+tun/{on=1;next} /^[0-9]+:/{on=0} on')"
global_cnt="$(printf '%s\n' "$v6_out" | grep -cE 'inet6[[:space:]]+[23][0-9a-fA-F]{3}:' || true)"
if [ "$global_cnt" -ne 0 ]; then
    echo "FAIL T6 ($TRUST_LABEL): found $global_cnt global IPv6 addr(s) on tun interface" >&2
    exit 1
fi
echo "PASS T6 ($TRUST_LABEL): tun_ifaces=$has_tun global_v6_on_tun=0"
