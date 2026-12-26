#!/usr/bin/env bash
# T7: L4 per-app anti-tracking firewall + plain UDP/53 egress guard check (SPEC 9.3, 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T7: no device attached"; exit 2; }
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
        --es cmd firewall-set --es package "$PKG" --es action allow --ez wifi true --ez cellular true >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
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
get_stats() {
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd netstack-stats >/dev/null
    await_ctrl netstack-stats || true
}
uid="$(adb_run shell "pm list packages -U $PKG" | tr -d '\r' | sed -n 's/.*uid:\([0-9][0-9]*\).*/\1/p' | head -n1)"
[ -n "$uid" ] || uid="10466"
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd firewall-set --es package "$PKG" --es action block --ez wifi false --ez cellular false >/dev/null
fw_set="$(await_ctrl firewall-set || true)"
[ -n "$fw_set" ] || { echo "FAIL T7 ($TRUST_LABEL): missing firewall-set response" >&2; exit 1; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd explain --es target 8.8.8.8 --ei port 53 --ei proto 17 --ei uid "$uid" >/dev/null
exp_blk="$(await_ctrl explain || true)"
[ -n "$exp_blk" ] || { echo "FAIL T7 ($TRUST_LABEL): missing explain response" >&2; exit 1; }
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd firewall-set --es package "$PKG" --es action allow --ez wifi true --ez cellular true >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-start --es split_mode direct >/dev/null
st_before=""
for _ in $(seq 1 20); do
    st_before="$(get_stats)"
    if printf '%s\n' "$st_before" | grep -q '"active":true'; then break; fi
    sleep 0.25
done
[ -n "$st_before" ] || { echo "FAIL T7 ($TRUST_LABEL): missing netstack-stats before UDP/53 probe" >&2; exit 1; }
adb_run shell "printf '\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' | timeout 2 nc -u -W 1 8.8.8.8 53 >/dev/null 2>&1 || true"
sleep 0.3
st_after="$(get_stats)"
[ -n "$st_after" ] || { echo "FAIL T7 ($TRUST_LABEL): missing netstack-stats after UDP/53 probe" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$fw_set" "$exp_blk" "$st_before" "$st_after" "$TRUST_LABEL" <<'PY'
import json, sys
fw, exp, sb, sa, trust = json.loads(sys.argv[1]), json.loads(sys.argv[2]), json.loads(sys.argv[3]), json.loads(sys.argv[4]), sys.argv[5]
if not fw.get("ok") or int(fw.get("applied", 0)) < 1:
    print(f"FAIL T7 ({trust}): firewall-set failed: {fw}", file=sys.stderr); sys.exit(1)
if exp.get("direction") != "block" or exp.get("rule") != "app_firewall_block":
    print(f"FAIL T7 ({trust}): firewall block not enforced: {exp}", file=sys.stderr); sys.exit(1)
if not sb.get("active") or not sa.get("active"):
    print(f"FAIL T7 ({trust}): tunnel inactive during UDP/53 guard check", file=sys.stderr); sys.exit(1)
b0, b1 = int(sb.get("blocked_packets", 0)), int(sa.get("blocked_packets", 0))
if b1 <= b0:
    print(f"FAIL T7 ({trust}): plain UDP/53 to 8.8.8.8:53 was not blocked (blocked_packets {b0} -> {b1})", file=sys.stderr); sys.exit(1)
print(f"PASS T7 ({trust}): app_firewall=block udp53_guard_blocked={b1 - b0} transport={fw.get('transport')}")
PY
