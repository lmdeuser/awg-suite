#!/usr/bin/env bash
# T3: resolver echo verifies DoT upstream with DNSSEC enforcing (SPEC 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T3: no device attached"; exit 2; }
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
[ "$ready" -eq 1 ] || { echo "FAIL T3 ($TRUST_LABEL): resolver did not reach active state" >&2; exit 1; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd dns-probe --es qname cloudflare.com --ei qtype 1 --ez disable_ipv6 true >/dev/null
res="$(await_ctrl dns-probe || true)"
[ -n "$res" ] || { echo "FAIL T3 ($TRUST_LABEL): missing dns-probe response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$res" "$TRUST_LABEL" <<'PY'
import json, sys
r, trust = json.loads(sys.argv[1]), sys.argv[2]
if trust == "trusted" and r.get("ok") is False and int(r.get("protected_fds", 0)) > 0:
    print("NA T3: trusted home gateway blocks WAN DoT :853 (authoritative check on untrusted)")
    sys.exit(2)
if not r.get("ok") or r.get("rcode") != 0 or int(r.get("ancount", 0)) < 1:
    print(f"FAIL T3 ({trust}): DoT probe failed: {r}", file=sys.stderr); sys.exit(1)
if r.get("dnssec") != "enforcing" or r.get("pinning") not in ("system", "pinned"):
    print(f"FAIL T3 ({trust}): unexpected pinning/dnssec: {r}", file=sys.stderr); sys.exit(1)
print(f"PASS T3 ({trust}): dot_upstream pinning={r['pinning']} dnssec={r['dnssec']} ancount={r['ancount']}")
PY
