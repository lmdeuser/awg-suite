#!/usr/bin/env bash
# T12: TunBridge (lwIP) + GoAwgIface + NetworkRequest(NOT_VPN) + path-change DNS cache flush.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T12: no device attached"; exit 2; }

TRUST_ROOT="$ROOT"
# shellcheck source=/dev/null
source "$ROOT/tests/adb/trust_lib.sh"

ORIG_WIFI="$(trust_snapshot_wifi)"
SWITCHED=0
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
    if [ "$SWITCHED" -eq 1 ]; then
        if [ "$TRUST_LABEL" = "untrusted" ]; then
            trust_enter untrusted >/dev/null 2>&1 || true
        else
            trust_restore_wifi "${ORIG_WIFI:-1}" >/dev/null 2>&1 || true
        fi
    else
        [ -n "$ORIG_WIFI" ] && trust_restore_wifi "$ORIG_WIFI" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

await_ctrl_cmd() {
    local want="$1" line="" i
    for i in $(seq 1 20); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.2
    done
    return 1
}

query_netstack_stats() {
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd netstack-stats >/dev/null
    await_ctrl_cmd netstack-stats
}

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-start \
    --ez compact_cache false --ez disable_ipv6 true --es split_mode ru-bypass >/dev/null

stats_up=""
for _ in $(seq 1 20); do
    stats_up="$(query_netstack_stats || true)"
    if printf '%s\n' "$stats_up" | grep -q '"active":true'; then
        break
    fi
    sleep 0.3
done
[ -n "$stats_up" ] || { echo "FAIL T12 ($TRUST_LABEL): missing netstack-stats" >&2; exit 1; }

init_nh="$(PYTHONDONTWRITEBYTECODE=1 python3 -B - "$stats_up" "$TRUST_LABEL" <<'PY'
import json, sys
o = json.loads(sys.argv[1])
trust = sys.argv[2]
errs = []
if o.get("active") is not True: errs.append("active!=true")
if int(o.get("mtu", 0)) != 1280: errs.append(f"mtu={o.get('mtu')}")
if int(o.get("mss_clamp", 0)) != 1240: errs.append(f"mss_clamp={o.get('mss_clamp')}")
if int(o.get("protected_fds", 0)) < 1: errs.append(f"protected_fds={o.get('protected_fds')}")
if o.get("setsocknetwork_skipped") is not False: errs.append(f"setsocknetwork_skipped={o.get('setsocknetwork_skipped')}")
if int(o.get("net_handle", 0)) <= 0: errs.append(f"net_handle={o.get('net_handle')}")
if errs:
    print(f"FAIL T12 ({trust}) pre-switch: {', '.join(errs)} | {sys.argv[1]}", file=sys.stderr)
    sys.exit(1)
print(o["net_handle"])
PY
)"

other_cls="untrusted"
[ "$TRUST_LABEL" = "untrusted" ] && other_cls="trusted"
if trust_enter "$other_cls" >/dev/null 2>&1; then
    SWITCHED=1
    stats_sw=""
    for _ in $(seq 1 25); do
        stats_sw="$(query_netstack_stats || true)"
        if PYTHONDONTWRITEBYTECODE=1 python3 -B - "$stats_sw" "$init_nh" <<'PY'
import json, sys
o = json.loads(sys.argv[1]); init_nh = int(sys.argv[2])
sys.exit(0 if (int(o.get("path_changes", 0)) >= 1 and int(o.get("resolver_flush_count", 0)) >= 2 and int(o.get("net_handle", 0)) not in (0, init_nh)) else 1)
PY
        then
            break
        fi
        sleep 0.3
    done
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$stats_sw" "$init_nh" "$TRUST_LABEL" <<'PY'
import json, sys
o = json.loads(sys.argv[1]); init_nh = int(sys.argv[2]); trust = sys.argv[3]
errs = []
if o.get("active") is not True: errs.append("active!=true")
if int(o.get("net_handle", 0)) in (0, init_nh): errs.append(f"net_handle={o.get('net_handle')} did not switch from {init_nh}")
if int(o.get("path_changes", 0)) < 1: errs.append(f"path_changes={o.get('path_changes')}")
if int(o.get("resolver_flush_count", 0)) < 2: errs.append(f"resolver_flush_count={o.get('resolver_flush_count')}")
if o.get("setsocknetwork_skipped") is not False: errs.append(f"setsocknetwork_skipped={o.get('setsocknetwork_skipped')}")
if errs:
    print(f"FAIL T12 ({trust}) post-switch: {', '.join(errs)} | {sys.argv[1]}", file=sys.stderr)
    sys.exit(1)
PY
fi

echo "PASS T12 ($TRUST_LABEL): mtu=1280 mss_clamp=1240 init_nh=$init_nh stats=${stats_sw:-$stats_up}"
