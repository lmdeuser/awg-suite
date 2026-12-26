#!/usr/bin/env bash
# M8-001: Verify Phase 2 VLESS/Reality, Shadowsocks AEAD, Trojan TLS, and URI/subscription codec on device.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T_M8_TRANSPORTS: no device attached"; exit 2; }
await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 50); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done; return 1
}
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd m8-transport-self-test >/dev/null
res="$(await_ctrl m8-transport-self-test || true)"
[ -n "$res" ] || { echo "FAIL T_M8_TRANSPORTS ($TRUST_LABEL): missing ctrl response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$res" "$TRUST_LABEL" <<'PY'
import json, sys
r, trust = json.loads(sys.argv[1]), sys.argv[2]
errs = []
if not r.get("ok"): errs.append("ok!=true")
if not r.get("codec_ok"): errs.append("codec_ok!=true")
if not r.get("vless_reality"): errs.append("vless_reality!=true")
if not r.get("shadowsocks_aead"): errs.append("shadowsocks_aead!=true")
if not r.get("trojan_tls"): errs.append("trojan_tls!=true")
if int(r.get("protected_fds", 0)) < 4: errs.append(f"protected_fds={r.get('protected_fds')}")
if errs:
    print(f"FAIL T_M8_TRANSPORTS ({trust}): {', '.join(errs)} | {r}", file=sys.stderr); sys.exit(1)
print(f"PASS T_M8_TRANSPORTS ({trust}): vless_reality=true ss_aead=true trojan_tls=true codec=true protected_fds={r['protected_fds']}")
PY
