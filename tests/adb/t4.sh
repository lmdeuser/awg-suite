#!/usr/bin/env bash
# T4: DoH endpoint :443 guard rejects TCP/UDP :443 to doh-endpoints (SPEC 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T4: no device attached"; exit 2; }
had_policy=0
if adb_run shell "run-as $PKG test -f files/policy.conf" >/dev/null 2>&1; then
    had_policy=1
    adb_run shell "run-as $PKG cp files/policy.conf files/policy.conf.t4bak" >/dev/null 2>&1 || true
fi
cleanup() {
    set +e
    if [ "$had_policy" -eq 1 ]; then
        adb_run shell "run-as $PKG mv -f files/policy.conf.t4bak files/policy.conf" >/dev/null 2>&1 || true
    else
        adb_run shell "run-as $PKG rm -f files/policy.conf files/policy.conf.t4bak" >/dev/null 2>&1 || true
    fi
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-stop >/dev/null 2>&1 || true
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
printf 'default_mode = vpn\nkill_switch = false\nblock_client_doh = true\n' | \
    adb_run shell "run-as $PKG sh -c 'mkdir -p files && cat > files/policy.conf'"
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-start >/dev/null
sleep 1
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd explain --es target 1.1.1.1 --ei port 443 --ei proto 6 >/dev/null
r_tcp="$(await_ctrl explain || true)"
[ -n "$r_tcp" ] || { echo "FAIL T4 ($TRUST_LABEL): missing tcp explain response" >&2; exit 1; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd explain --es target 8.8.8.8 --ei port 443 --ei proto 17 >/dev/null
r_udp="$(await_ctrl explain || true)"
[ -n "$r_udp" ] || { echo "FAIL T4 ($TRUST_LABEL): missing udp explain response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$r_tcp" "$r_udp" "$TRUST_LABEL" <<'PY'
import json, sys
rt, ru, trust = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
for tag, obj in (("tcp", rt), ("udp", ru)):
    if obj.get("direction") != "block" or obj.get("rule") != "client_doh_block":
        print(f"FAIL T4 ({trust}): {tag} DoH not blocked: {obj}", file=sys.stderr); sys.exit(1)
print(f"PASS T4 ({trust}): doh_tcp=client_doh_block doh_udp=client_doh_block")
PY
