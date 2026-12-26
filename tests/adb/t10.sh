#!/usr/bin/env bash
# T10: untrusted horizon seals .lan zone -> NXDOMAIN (SPEC 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T10: no device attached"; exit 2; }

HAD_HDIR=0
if adb_run shell "run-as $PKG test -d files/horizons.d" 2>/dev/null; then
    HAD_HDIR=1
    adb_run shell "run-as $PKG sh -c 'rm -rf files/horizons.d.t10bak && mv files/horizons.d files/horizons.d.t10bak'"
fi

cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-stop >/dev/null 2>&1 || true
    if [ "$HAD_HDIR" -eq 1 ]; then
        adb_run shell "run-as $PKG sh -c 'rm -rf files/horizons.d && mv files/horizons.d.t10bak files/horizons.d'" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 30); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.2
    done
    return 1
}

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd horizon-probe >/dev/null
h_line="$(await_ctrl horizon-probe || true)"
[ -n "$h_line" ] || { echo "FAIL T10 ($TRUST_LABEL): missing horizon-probe response" >&2; exit 1; }

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-start \
    --ez compact_cache false --ez disable_ipv6 true >/dev/null
sleep 0.6

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd dns-probe --es qname "probe.lan" --ei qtype 1 --ez disable_ipv6 true >/dev/null
d_line="$(await_ctrl dns-probe || true)"
[ -n "$d_line" ] || { echo "FAIL T10 ($TRUST_LABEL): missing dns-probe response" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$h_line" "$d_line" "$TRUST_LABEL" <<'PY'
import json, sys
h = json.loads(sys.argv[1])
d = json.loads(sys.argv[2])
trust = sys.argv[3]
errs = []
if h.get("trusted") is not False: errs.append("expected untrusted horizon")
if "lan" not in (h.get("sealed_zones") or []): errs.append(f"lan not sealed: {h.get('sealed_zones')}")
if d.get("ok") is not True or d.get("rcode") != 3 or int(d.get("ancount", -1)) != 0:
    errs.append(f"probe.lan expected NXDOMAIN(3)/ancount=0, got {d}")
if errs:
    print(f"FAIL T10 ({trust}): {'; '.join(errs)}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T10 ({trust}): untrusted horizon sealed_zones={h['sealed_zones']} probe.lan -> NXDOMAIN (rcode=3)")
PY
