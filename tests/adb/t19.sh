#!/usr/bin/env bash
# T19: tether_mode=dns reports degraded/offload-risk honestly and filters DNS via DnsLibs (SPEC 8.5, 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T19: no device attached"; exit 2; }

cleanup() {
    set +e
    adb_run shell "run-as $PKG rm -f files/t19_dumpsys.txt" >/dev/null 2>&1 || true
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

dumpsys_out="$(adb_run shell dumpsys tethering | tr -d '\r' | grep -E "enableBpfOffload|mIsBpfEnabled|TetheredState|Current upstream interface" || true)"
printf '%s\n' "$dumpsys_out" | adb_run shell "run-as $PKG sh -c 'mkdir -p files && cat > files/t19_dumpsys.txt'"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-mode --es mode dns >/dev/null
mode_res="$(await_ctrl tether-mode || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd tether-status --es dumpsys_file t19_dumpsys.txt >/dev/null
st_res="$(await_ctrl tether-status || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd adblock-probe >/dev/null
ab_res="$(await_ctrl adblock-probe || true)"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$mode_res" "$st_res" "$ab_res" "$TRUST_LABEL" <<'PY'
import json, sys
m = json.loads(sys.argv[1])
st = json.loads(sys.argv[2])
ab = json.loads(sys.argv[3])
trust = sys.argv[4]
errs = []
if not m.get("ok"): errs.append(f"tether-mode failed: {m}")
if st.get("mode") != "dns": errs.append(f"mode={st.get('mode')}")
want_status = "offload-risk" if st.get("bpf_offload_enabled") else "degraded"
if st.get("status") != want_status: errs.append(f"status={st.get('status')} want={want_status}")
if st.get("clients_filtered_dns") is not True: errs.append("clients_filtered_dns!=true")
if st.get("clients_direct_data") is not True: errs.append("clients_direct_data!=true")
if ab.get("ok") is not True or ab.get("verdict") != "always_null":
    errs.append(f"adblock-probe failed: {ab}")
if errs:
    print(f"FAIL T19 ({trust}): {'; '.join(errs)}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T19 ({trust}): tether={st['status']} bpf_offload={st['bpf_offload_enabled']} adblock={ab['blocked']['addresses']}")
PY
