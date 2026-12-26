#!/usr/bin/env bash
# T1: explain google.com after connect -> vpn, rule vpn_domains_v4, and audit -> healthy (SPEC 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T1: no device attached"; exit 2; }

HAD_PREV=0
if adb_run shell run-as "$PKG" test -f files/direct-exceptions.conf 2>/dev/null; then
    HAD_PREV=1
    adb_run shell run-as "$PKG" cp files/direct-exceptions.conf files/direct-exceptions.conf.t1bak
fi

cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
    if [ "$HAD_PREV" -eq 1 ]; then
        adb_run shell run-as "$PKG" mv files/direct-exceptions.conf.t1bak files/direct-exceptions.conf >/dev/null 2>&1 || true
    else
        adb_run shell run-as "$PKG" rm -f files/direct-exceptions.conf >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 20); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.2
    done
    return 1
}

# Exercise real C++ direct-exceptions.conf parser via nativePolicyApplyFiles on tunnel start.
adb_run shell "run-as $PKG sh -c 'mkdir -p files && printf \"vpn google.com\n\" > files/direct-exceptions.conf'"
adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-start \
    --ez compact_cache false --ez disable_ipv6 true --es split_mode ru-bypass >/dev/null

for _ in $(seq 1 20); do
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd netstack-stats >/dev/null
    st="$(await_ctrl netstack-stats || true)"
    if printf '%s\n' "$st" | grep -q '"active":true'; then break; fi
    sleep 0.3
done

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd explain --es target google.com --ei port 443 --ei proto 6 >/dev/null
exp_line="$(await_ctrl explain || true)"
[ -n "$exp_line" ] || { echo "FAIL T1 ($TRUST_LABEL): missing explain response" >&2; exit 1; }

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd audit >/dev/null
aud_line="$(await_ctrl audit || true)"
[ -n "$aud_line" ] || { echo "FAIL T1 ($TRUST_LABEL): missing audit response" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$exp_line" "$aud_line" "$TRUST_LABEL" <<'PY'
import json, sys
exp = json.loads(sys.argv[1])
aud = json.loads(sys.argv[2])
trust = sys.argv[3]
errs = []
if exp.get("ok") is not True or exp.get("cmd") != "explain": errs.append("explain not ok")
if exp.get("direction") != "vpn": errs.append(f"direction={exp.get('direction')}")
if exp.get("rule") != "vpn_domains_v4": errs.append(f"rule={exp.get('rule')}!=vpn_domains_v4")
if exp.get("tunnel_active") is not True: errs.append("tunnel_active!=true")
if aud.get("ok") is not True or aud.get("cmd") != "audit": errs.append("audit not ok")
if aud.get("healthy") is not True: errs.append(f"audit unhealthy: {aud.get('errors')}")
if int(aud.get("checks", {}).get("ru_intervals", 0)) < 1000: errs.append("ru_intervals<1000")
if errs:
    print(f"FAIL T1 ({trust}): {', '.join(errs)} | exp={sys.argv[1]} aud={sys.argv[2]}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T1 ({trust}): explain google.com -> {exp['direction']}/{exp['rule']} audit=healthy ru_intervals={aud['checks']['ru_intervals']}")
PY
