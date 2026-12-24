#!/usr/bin/env bash
# T26 + T5: Verify DNSSEC enforcing, DoT resolution, canary NXDOMAIN, and AAAA strip on device.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T26: no device attached"; exit 2; }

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
    echo "FAIL T26 ($TRUST_LABEL): AwgVpnService TUN did not reach tunnel_active=true (last=${line:-empty})" >&2
    return 1
}

run_probe() {
    local qname="$1" qtype="$2" i line="" payload
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
        --es cmd dns-probe --es qname "$qname" --ei qtype "$qtype" --ez disable_ipv6 true >/dev/null
    for i in $(seq 1 30); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"dns-probe"' | tail -n1 || true)"
        [ -n "$line" ] && break
        sleep 0.3
    done
    if [ -z "$line" ]; then
        echo "FAIL T26 ($TRUST_LABEL): no dns-probe output for $qname qtype=$qtype" >&2
        return 1
    fi
    payload="${line#*AWGCTRL*: }"
    printf '%s\n' "$payload"
}

check_probe_json() {
    local payload="$1" qname="$2" want_ok="$3" want_rcode="$4" min_an="$5" max_an="$6" min_prot="$7"
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$payload" "$qname" "$want_ok" "$want_rcode" "$min_an" "$max_an" "$min_prot" "$TRUST_LABEL" <<'PY'
import json
import sys

obj = json.loads(sys.argv[1])
qname = sys.argv[2]
want_ok = sys.argv[3] == "1"
want_rcode = int(sys.argv[4])
min_an = int(sys.argv[5])
max_an = int(sys.argv[6])
min_prot = int(sys.argv[7])
trust = sys.argv[8]

errs = []
if want_ok and obj.get("ok") is not True:
    errs.append(f"ok={obj.get('ok')}")
if obj.get("rcode") != want_rcode:
    errs.append(f"rcode={obj.get('rcode')} != {want_rcode}")
an = obj.get("ancount", -1)
if an < min_an or (max_an >= 0 and an > max_an):
    errs.append(f"ancount={an} not in [{min_an}, {max_an}]")
if min_prot > 0 and obj.get("protected_fds", 0) < min_prot:
    errs.append(f"protected_fds={obj.get('protected_fds')} < {min_prot}")
if errs:
    print(f"FAIL T26 ({trust}) {qname}: {', '.join(errs)} | payload={sys.argv[1]}", file=sys.stderr)
    sys.exit(1)
PY
}

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-start \
    --ez compact_cache false --ez disable_ipv6 true >/dev/null
wait_service_up

p1="$(run_probe "dnssec-failed.org" 1)"
p2="$(run_probe "cloudflare.com" 1)"
if [ "$TRUST_LABEL" = "trusted" ] && PYTHONDONTWRITEBYTECODE=1 python3 -B - "$p1" "$p2" <<'PY'
import json, sys
a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
blocked = (a.get("ok") is False and b.get("ok") is False and a.get("protected_fds", 0) > 0 and b.get("protected_fds", 0) > 0)
sys.exit(0 if blocked else 1)
PY
then
    echo "NA T26: trusted home gateway blocks WAN DoT :853 (authoritative check on untrusted)"
    exit 2
fi
check_probe_json "$p1" "dnssec-failed.org" 1 2 0 0 0
check_probe_json "$p2" "cloudflare.com" 1 0 1 -1 1

p3="$(run_probe "use-application-dns.net." 1)"
check_probe_json "$p3" "use-application-dns.net." 0 3 0 0 0

p4="$(run_probe "google.com" 28)"
check_probe_json "$p4" "google.com(AAAA)" 1 0 0 0 0

echo "PASS T26 ($TRUST_LABEL): dnssec-failed=SERVFAIL cloudflare=NOERROR canary=NXDOMAIN aaaa=EMPTY"
