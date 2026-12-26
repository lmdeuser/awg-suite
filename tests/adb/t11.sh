#!/usr/bin/env bash
# T11: trusted horizon + auto_home_horizon + standby_vpn -> tunnel_active=false (in-process direct under lockdown), internet up (SPEC 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T11: no device attached"; exit 2; }

TMP="$(mktemp -d /var/tmp/awg-suite-t11.XXXXXX)"
SRV_PID=""; STUB_PORT=""
HAD_HDIR=0
if adb_run shell "run-as $PKG test -d files/horizons.d" 2>/dev/null; then
    HAD_HDIR=1
    adb_run shell "run-as $PKG sh -c 'rm -rf files/horizons.d.t11bak && mv files/horizons.d files/horizons.d.t11bak'"
fi

cleanup() {
    set +e
    [ -n "$SRV_PID" ] && { kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; }
    [ -n "$STUB_PORT" ] && adb_run reverse --remove "tcp:$STUB_PORT" >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
    adb_run shell "run-as $PKG rm -rf files/horizons.d" >/dev/null 2>&1 || true
    if [ "$HAD_HDIR" -eq 1 ]; then
        adb_run shell "run-as $PKG mv files/horizons.d.t11bak files/horizons.d" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$TMP"
}
trap cleanup EXIT INT TERM

# Ephemeral self-signed TLS cert for SPKI CERT_NONE verification (works on any user network, zero hardcoded IPs).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=horizon-stub.home.arpa" -keyout "$TMP/srv.key" -out "$TMP/srv.crt" >/dev/null 2>&1
SPKI_HEX="$(openssl x509 -in "$TMP/srv.crt" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 | awk '{print $NF}')"
[ "${#SPKI_HEX}" -eq 64 ] || { echo "FAIL T11: failed to compute SPKI pin" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" > "$TMP/port.txt" 2> "$TMP/stub.log" <<'PY' &
import socketserver, ssl, sys
d = sys.argv[1]
class H(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with self.server.ctx.wrap_socket(self.request, server_side=True) as s:
                s.settimeout(1.0)
                try: s.recv(16)
                except Exception: pass
        except Exception:
            pass
class S(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True; daemon_threads = True
srv = S(("127.0.0.1", 0), H)
srv.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
srv.ctx.load_cert_chain(f"{d}/srv.crt", f"{d}/srv.key")
print(f"PORT {srv.server_address[1]}", flush=True)
srv.serve_forever()
PY
SRV_PID=$!

for _ in $(seq 1 50); do
    read -r tag STUB_PORT < "$TMP/port.txt" 2>/dev/null || true
    [ "${tag:-}" = "PORT" ] && [ -n "$STUB_PORT" ] && break
    sleep 0.1
done
[ -n "$STUB_PORT" ] || { echo "FAIL T11: TLS stub failed to bind" >&2; exit 1; }
adb_run reverse "tcp:$STUB_PORT" "tcp:$STUB_PORT" >/dev/null

await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 30); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.2
    done
    return 1
}

# Stage dynamic gateway=auto profile with real SPKI pin (adapts to whatever uplink the device is on).
cat > "$TMP/t11.conf" <<EOF
name = t11-home
gateway = auto
tls_host = 127.0.0.1
tls_port = $STUB_PORT
spki_sha256 = $SPKI_HEX
local_zone = lan
standby_vpn = true
EOF
adb_run shell "run-as $PKG sh -c 'mkdir -p files/horizons.d && cat > files/horizons.d/t11.conf && chmod 0600 files/horizons.d/t11.conf'" < "$TMP/t11.conf"
adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null

# 1. Decoupling check: auto_home_horizon=false -> trusted=true, standby_home_gateway=false.
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd horizon-probe --ez auto_home_horizon false --ez apply_standby false >/dev/null
dec_line="$(await_ctrl horizon-probe || true)"
[ -n "$dec_line" ] || { echo "FAIL T11 ($TRUST_LABEL): missing decoupled horizon-probe response" >&2; exit 1; }

# 2. Standby activation under lockdown: auto_home_horizon=true + apply_standby=true.
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd horizon-probe --ez auto_home_horizon true --ez apply_standby true >/dev/null
stb_line="$(await_ctrl horizon-probe || true)"
[ -n "$stb_line" ] || { echo "FAIL T11 ($TRUST_LABEL): missing standby horizon-probe response" >&2; exit 1; }

# 3. Verify internet reachability while in-process direct standby is active (tunnel_active=false).
inet_ok=0
if adb_run shell ping -c 1 -W 5 1.1.1.1 >/dev/null 2>&1 || adb_run shell ping -c 1 -W 5 9.9.9.9 >/dev/null 2>&1; then
    inet_ok=1
fi

# 4. Wrong SPKI pin must fail closed.
sed "s/$SPKI_HEX/ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/" "$TMP/t11.conf" > "$TMP/t11_bad.conf"
adb_run shell "run-as $PKG sh -c 'cat > files/horizons.d/t11.conf'" < "$TMP/t11_bad.conf"
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd horizon-probe --ez auto_home_horizon true --ez apply_standby false >/dev/null
bad_line="$(await_ctrl horizon-probe || true)"
[ -n "$bad_line" ] || { echo "FAIL T11 ($TRUST_LABEL): missing wrong-pin horizon-probe response" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$dec_line" "$stb_line" "$bad_line" "$inet_ok" "$TRUST_LABEL" <<'PY'
import json, sys
dec, stb, bad = (json.loads(a) for a in sys.argv[1:4])
inet_ok = int(sys.argv[4]) == 1
trust = sys.argv[5]
errs = []
if dec.get("trusted") is not True or dec.get("standby_home_gateway") is not False:
    errs.append(f"decoupling failed: {dec}")
if stb.get("trusted") is not True or stb.get("standby_home_gateway") is not True:
    errs.append(f"standby eval failed: {stb}")
if stb.get("tunnel_active") is not False or stb.get("standby_direct") is not True:
    errs.append(f"expected tunnel_active=false & standby_direct=true, got {stb}")
if not inet_ok:
    errs.append("internet unreachable during standby direct passthrough")
if bad.get("trusted") is not False or bad.get("standby_home_gateway") is not False:
    errs.append(f"wrong pin did not fail closed: {bad}")
if errs:
    print(f"FAIL T11 ({trust}): {'; '.join(errs)}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T11 ({trust}): decoupled=ok standby_direct=true tunnel_active=false internet=up wrong_pin=rejected")
PY
