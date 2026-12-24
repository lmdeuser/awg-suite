#!/usr/bin/env bash
# T27: Pinned DoT stub stress (200 queries OK + wrong SAN fail-closed) over reverse port forward.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
GOOD_COUNT="${T27_GOOD_COUNT:-200}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T27: no device attached"; exit 2; }

TMP="$(mktemp -d /var/tmp/awg-suite-t27.XXXXXX)"
SRV_PID=""; GOOD_PORT=""; WRONG_PORT=""
cleanup() {
    set +e
    [ -n "$SRV_PID" ] && { kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; }
    [ -n "$GOOD_PORT" ] && adb_run reverse --remove "tcp:$GOOD_PORT" >/dev/null 2>&1 || true
    [ -n "$WRONG_PORT" ] && adb_run reverse --remove "tcp:$WRONG_PORT" >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-stop >/dev/null 2>&1 || true
    adb_run shell "run-as $PKG rm -f files/state/dot-stub-ca.pem" >/dev/null 2>&1 || true
    rm -rf -- "$TMP"
}
trap cleanup EXIT INT TERM

for spec in "good:dot-stub.example.com" "wrong:wrong.example"; do
    name="${spec%%:*}"; san="${spec#*:}"
    openssl req -x509 -newkey rsa:2048 -nodes -not_before 20200101000000Z -not_after 20350101000000Z -subj "/CN=$san" \
        -addext "subjectAltName=DNS:$san,IP:127.0.0.1" -keyout "$TMP/$name.key" -out "$TMP/$name.crt" >/dev/null 2>&1
done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" > "$TMP/ports.txt" 2> "$TMP/stub.log" <<'PY' &
import os, socketserver, ssl, struct, sys, threading
d = sys.argv[1]
def rx(s, k):
    b = b""
    while len(b) < k and (c := s.recv(k - len(b))): b += c
    return b if len(b) == k else b""
def reply(q):
    i = 12
    while i < len(q) and q[i] != 0: i += 1 + q[i]
    if i + 5 > len(q): return b""
    return q[:2] + bytes([(q[2] & 1) | 0x80, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]) + q[12:i+5] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc6\x33\x64\x2a"
class H(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with self.server.ctx.wrap_socket(self.request, server_side=True) as s:
                while len(lb := rx(s, 2)) == 2:
                    if (n := struct.unpack("!H", lb)[0]) > 0 and len(buf := rx(s, n)) == n and (r := reply(buf)):
                        s.sendall(struct.pack("!H", len(r)) + r)
        except Exception as e:
            print(f"TLS_ERR {e}", file=sys.stderr, flush=True)
class S(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True; daemon_threads = True
def mk(c, k):
    s = S(("127.0.0.1", 0), H); s.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); s.ctx.load_cert_chain(c, k); return s
g, w = mk(f"{d}/good.crt", f"{d}/good.key"), mk(f"{d}/wrong.crt", f"{d}/wrong.key")
print(f"PORTS {g.server_address[1]} {w.server_address[1]}", flush=True)
threading.Thread(target=w.serve_forever, daemon=True).start(); g.serve_forever()
PY
SRV_PID=$!

for _ in $(seq 1 50); do
    read -r tag GOOD_PORT WRONG_PORT < "$TMP/ports.txt" 2>/dev/null || true
    [ "${tag:-}" = "PORTS" ] && [ -n "$GOOD_PORT" ] && [ -n "$WRONG_PORT" ] && break
    sleep 0.1
done
[ -n "$GOOD_PORT" ] && [ -n "$WRONG_PORT" ] || { echo "FAIL T27: DoT stub failed to bind ports" >&2; exit 1; }

adb_run reverse "tcp:$GOOD_PORT" "tcp:$GOOD_PORT" >/dev/null
adb_run reverse "tcp:$WRONG_PORT" "tcp:$WRONG_PORT" >/dev/null
adb_run shell "run-as $PKG sh -c 'mkdir -p files/state && cat > files/state/dot-stub-ca.pem && chmod 0600 files/state/dot-stub-ca.pem'" < "$TMP/good.crt"
APP_BUNDLE="$(adb_run shell "run-as $PKG pwd" | tr -d '\r')/files/state/dot-stub-ca.pem"

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd resolver-start \
    --ez compact_cache false --ez disable_ipv6 true >/dev/null
for _ in $(seq 1 15); do
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd status >/dev/null 2>&1 || true
    sleep 0.2
    adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"status"' | tail -n1 | grep -q '"tunnel_active":true' && break || true
done

run_dot_probe() {
    local qname="$1" port="$2" line=""
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
        --es cmd dns-probe --es qname "$qname" --ei qtype 1 --es bundle "$APP_BUNDLE" \
        --es host_port "127.0.0.1@${port}#dot-stub.example.com" --ez disable_ipv6 true >/dev/null
    for _ in $(seq 1 25); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"dns-probe"' | tail -n1 || true)"
        [ -n "$line" ] && break; sleep 0.1
    done
    [ -n "$line" ] || { echo "FAIL T27 ($TRUST_LABEL): no dns-probe line for $qname" >&2; return 1; }
    printf '%s\n' "${line#*AWGCTRL*: }"
}

for i in $(seq 1 "$GOOD_COUNT"); do
    p="$(run_dot_probe "q${i}.dot-stub.example.com" "$GOOD_PORT")"
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$p" "$i" "$TRUST_LABEL" "$TMP/stub.log" <<'PY'
import json, pathlib, sys
o = json.loads(sys.argv[1])
if not (o.get("ok") is True and o.get("rcode") == 0 and o.get("ancount", 0) >= 1 and o.get("pinning") == "pinned"):
    log = pathlib.Path(sys.argv[4]).read_text(errors="replace").strip()
    print(f"FAIL T27 ({sys.argv[3]}) good query #{sys.argv[2]}: {sys.argv[1]}" + (f" | stub: {log[-300:]}" if log else ""), file=sys.stderr)
    sys.exit(1)
PY
done

pw="$(run_dot_probe "wrongsan.dot-stub.example.com" "$WRONG_PORT")"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$pw" "$TRUST_LABEL" <<'PY'
import json, sys
o = json.loads(sys.argv[1])
if o.get("rcode") == 0 or o.get("ancount", 0) != 0:
    print(f"FAIL T27 ({sys.argv[2]}) expected wrong-SAN reject, got: {sys.argv[1]}", file=sys.stderr); sys.exit(1)
PY
echo "PASS T27 ($TRUST_LABEL): ${GOOD_COUNT}/${GOOD_COUNT} pinned DoT OK, wrong SAN rejected"
