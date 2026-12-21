#!/usr/bin/env bash
# T33: Pre-handshake send_payload UDP + TCP knock + expected_response over IProtectFd.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T33: no device attached"; exit 2; }

TMP="$(mktemp -d /var/tmp/awg-suite-t33.XXXXXX)"
STUB_PID=""; REV_PORT=""
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-stop >/dev/null 2>&1 || true
    [ -n "$STUB_PID" ] && kill "$STUB_PID" >/dev/null 2>&1 || true
    [ -n "$REV_PORT" ] && adb_run reverse --remove "tcp:${REV_PORT}" >/dev/null 2>&1 || true
    rm -rf -- "$TMP"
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
    echo "FAIL T33: AwgVpnService TUN did not reach tunnel_active=true (last=${line:-empty})" >&2
    return 1
}

await_ctrl_cmd() {
    local want="$1" line="" i
    for i in $(seq 1 20); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.2
    done
    return 1
}

check_send_json() {
    local payload="$1" label="$2" want_ok="$3" min_prot="$4"
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$payload" "$label" "$want_ok" "$min_prot" <<'PY'
import json, sys
obj = json.loads(sys.argv[1])
label, want_ok, min_prot = sys.argv[2], sys.argv[3] == "1", int(sys.argv[4])
if bool(obj.get("ok")) != want_ok or int(obj.get("protected_fds", -1)) < min_prot:
    print(f"FAIL T33 ({label}): payload={sys.argv[1]}", file=sys.stderr)
    sys.exit(1)
PY
}

adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-stop >/dev/null 2>&1 || true
sleep 0.3
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd awg-send-payload --es protocol udp --es ip 127.0.0.1 \
    --ez local_udp_echo true --ei timeout_ms 1000 \
    --es payload "'<b 0x50494e47>'" --es expected PONG >/dev/null
down_line="$(await_ctrl_cmd awg-send-payload || true)"
[ -n "$down_line" ] && check_send_json "$down_line" "fail-closed-down" 0 0 || { echo "FAIL T33: missing fail-closed output" >&2; exit 1; }

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-start \
    --ez compact_cache false --ez disable_ipv6 true >/dev/null
wait_service_up

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd awg-send-payload --es protocol udp --es ip 127.0.0.1 \
    --ez local_udp_echo true --ei timeout_ms 1500 \
    --es payload "'<b 0x50494e47> <r 4>'" --es expected PONG >/dev/null
udp_line="$(await_ctrl_cmd awg-send-payload || true)"
[ -n "$udp_line" ] && check_send_json "$udp_line" "udp" 1 1 || { echo "FAIL T33: UDP send_payload failed" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP/port" <<'PY' &
import socket, sys
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(2)
srv.settimeout(15)
with open(sys.argv[1], "w", encoding="ascii") as fh:
    fh.write(str(srv.getsockname()[1]))
try:
    cli, _ = srv.accept()
    with cli:
        cli.settimeout(5)
        if cli.recv(4096):
            cli.sendall(b"PONG")
finally:
    srv.close()
PY
STUB_PID=$!
for _ in $(seq 1 30); do
    [ -s "$TMP/port" ] && break
    sleep 0.1
done
REV_PORT="$(cat "$TMP/port" 2>/dev/null || true)"
[ -n "$REV_PORT" ] || { echo "FAIL T33: host TCP stub failed to bind" >&2; exit 1; }
adb_run reverse "tcp:${REV_PORT}" "tcp:${REV_PORT}" >/dev/null

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd awg-send-payload --es protocol tcp --es ip 127.0.0.1 \
    --ei port "$REV_PORT" --ei timeout_ms 2000 \
    --es payload "'<b 0xca01> <r 8>'" --es expected PONG >/dev/null
tcp_line="$(await_ctrl_cmd awg-send-payload || true)"
[ -n "$tcp_line" ] && check_send_json "$tcp_line" "tcp" 1 1 || { echo "FAIL T33: TCP send_payload failed" >&2; exit 1; }

echo "PASS T33: fail_closed=ok udp=ok tcp=ok (port=$REV_PORT)"
