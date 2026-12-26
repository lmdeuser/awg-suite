#!/usr/bin/env bash
# T5: AAAA query for google.com returns empty answer under disable_ipv6 (SPEC 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T5: no device attached"; exit 2; }
cleanup() {
    set +e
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
adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-start --ez disable_ipv6 true >/dev/null
ready=0
for _ in $(seq 1 15); do
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd status >/dev/null 2>&1 || true
    sleep 0.3
    st="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"status"' | tail -n1 || true)"
    if printf '%s\n' "$st" | grep -q '"tunnel_active":true'; then ready=1; break; fi
done
[ "$ready" -eq 1 ] || { echo "FAIL T5 ($TRUST_LABEL): resolver did not reach active state" >&2; exit 1; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd dns-probe --es qname google.com --ei qtype 28 --ez disable_ipv6 true >/dev/null
res="$(await_ctrl dns-probe || true)"
[ -n "$res" ] || { echo "FAIL T5 ($TRUST_LABEL): missing dns-probe response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$res" "$TRUST_LABEL" <<'PY'
import json, sys
r, trust = json.loads(sys.argv[1]), sys.argv[2]
if not r.get("ok") or r.get("rcode") != 0 or int(r.get("ancount", -1)) != 0:
    print(f"FAIL T5 ({trust}): AAAA not stripped: {r}", file=sys.stderr); sys.exit(1)
print(f"PASS T5 ({trust}): google.com AAAA rcode=0 ancount=0")
PY
