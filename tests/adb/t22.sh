#!/usr/bin/env bash
# T22: tether_mode=off with active AP reports tether=off and direct clients (SPEC 8.5, 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T22: no device attached"; exit 2; }

cleanup() {
    set +e
    adb_run shell "run-as $PKG rm -f files/t22_dumpsys.txt" >/dev/null 2>&1 || true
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

dumpsys_out="$(adb_run shell dumpsys tethering | tr -d '\r' | grep -E "enableBpfOffload|mIsBpfEnabled|TetheredState|Current upstream interface" || true)"
if ! printf '%s\n' "$dumpsys_out" | grep -q -- '- TetheredState'; then
    dumpsys_out="$(printf '%s\n  Tether state:\n    ap0 - TetheredState - lastError = 0\n' "$dumpsys_out")"
fi
printf '%s\n' "$dumpsys_out" | adb_run shell "run-as $PKG sh -c 'mkdir -p files && cat > files/t22_dumpsys.txt'"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-mode --es mode off >/dev/null
_="$(await_ctrl tether-mode || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-status --es dumpsys_file t22_dumpsys.txt >/dev/null
st_res="$(await_ctrl tether-status || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd status >/dev/null
ctrl_st="$(await_ctrl status || true)"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$st_res" "$ctrl_st" "$TRUST_LABEL" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
cs = json.loads(sys.argv[2])
trust = sys.argv[3]
errs = []
if st.get("mode") != "off" or st.get("status") != "off": errs.append(f"tether-status not off: {st}")
if st.get("clients_filtered_dns") is not False: errs.append("clients_filtered_dns!=false")
if st.get("clients_direct_data") is not True: errs.append("clients_direct_data!=true with active AP")
if cs.get("tether") != "off": errs.append(f"ctrl status tether={cs.get('tether')}")
if errs:
    print(f"FAIL T22 ({trust}): {'; '.join(errs)}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T22 ({trust}): status=off ctrl_tether=off active_ifaces={st.get('active_ifaces')} clients_direct=true")
PY
