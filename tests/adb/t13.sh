#!/usr/bin/env bash
# T13: pause TTL direct passthrough under lockdown, then resume restores VPN (SPEC 13, 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T13: no device attached"; exit 2; }
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resume >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 50); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done; return 1
}
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-start --es split_mode ru-bypass >/dev/null
active=0
for _ in $(seq 1 25); do
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd netstack-stats >/dev/null 2>&1 || true
    sleep 0.25
    st="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"netstack-stats"' | tail -n1 || true)"
    if printf '%s\n' "$st" | grep -q '"active":true'; then active=1; break; fi
done
[ "$active" -eq 1 ] || { echo "FAIL T13 ($TRUST_LABEL): tunnel did not reach active=true before pause" >&2; exit 1; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd pause --ei ttl 120 >/dev/null
p_res="$(await_ctrl pause || true)"
[ -n "$p_res" ] || { echo "FAIL T13 ($TRUST_LABEL): missing pause response" >&2; exit 1; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resume >/dev/null
r_res="$(await_ctrl resume || true)"
[ -n "$r_res" ] || { echo "FAIL T13 ($TRUST_LABEL): missing resume response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$p_res" "$r_res" "$TRUST_LABEL" <<'PY'
import json, sys
p, r, trust = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
errs = []
if not p.get("ok") or not p.get("paused") or not p.get("standby_direct") or int(p.get("remaining_sec", 0)) < 10:
    errs.append(f"pause failed: {p}")
if not r.get("ok") or r.get("paused") is not False or r.get("standby_direct") is not False or r.get("tunnel_active") is not True:
    errs.append(f"resume did not restore VPN: {r}")
if errs:
    print(f"FAIL T13 ({trust}): {'; '.join(errs)}", file=sys.stderr); sys.exit(1)
print(f"PASS T13 ({trust}): paused=true standby_direct=true ttl={p['remaining_sec']}s -> resumed tunnel_active=true")
PY
