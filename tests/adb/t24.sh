#!/usr/bin/env bash
# T24: Calibrated Option-A PSS budget gate (<= 65 MB / 66560 KB) with 2m/4m fallback.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

ASAN_ALLOW=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --asan-allow) ASAN_ALLOW=1; shift ;;
        *) echo "usage: $0 [--asan-allow]" >&2; exit 1 ;;
    esac
done

PKG="dev.awg.suite"
CEILING_KB=66560
WARN_KB=59392

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T24: no device attached"; exit 2; }

cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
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
    echo "FAIL T24: AwgVpnService TUN did not reach tunnel_active=true (last=${line:-empty})" >&2
    return 1
}

measure_pss_kb() {
    local compact="$1" mem_out
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-start \
        --ez compact_cache "$compact" --ez disable_ipv6 true >/dev/null
    wait_service_up || return 1
    sleep 2
    mem_out="$(adb_run shell dumpsys meminfo "$PKG" | tr -d '\r')"
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$mem_out" <<'PY'
import re
import sys

text = sys.argv[1]
m = re.search(r"\bTOTAL\s+PSS:\s*(\d+)", text) or re.search(r"^\s*TOTAL\s+(\d+)\b", text, re.M)
if not m or int(m.group(1)) <= 0:
    print("0")
    sys.exit(1)
print(m.group(1))
PY
}

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
pss_kb="$(measure_pss_kb false)" || { echo "FAIL T24: unable to parse TOTAL PSS for $PKG" >&2; exit 1; }
echo "T24_PRIMARY_PSS_KB=$pss_kb"

effective_kb="$pss_kb"
compact_kb=""
if [ "$pss_kb" -gt "$WARN_KB" ]; then
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
    sleep 0.5
    compact_kb="$(measure_pss_kb true)" || { echo "FAIL T24: unable to parse compact TOTAL PSS" >&2; exit 1; }
    echo "T24_COMPACT_PSS_KB=$compact_kb"
    effective_kb="$compact_kb"
fi

if [ "$effective_kb" -gt "$CEILING_KB" ]; then
    if [ "$ASAN_ALLOW" -eq 1 ]; then
        echo "PASS T24 (asan-allow): primary_kb=$pss_kb compact_kb=${compact_kb:-n/a} ceiling_kb=$CEILING_KB"
        exit 0
    fi
    echo "FAIL T24: effective PSS ${effective_kb} KB > ${CEILING_KB} KB (primary=${pss_kb} KB, compact=${compact_kb:-n/a} KB)" >&2
    exit 1
fi

echo "PASS T24: primary_kb=$pss_kb compact_kb=${compact_kb:-n/a} effective_kb=$effective_kb <= $CEILING_KB KB"
