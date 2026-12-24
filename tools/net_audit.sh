#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ADB_LOCK="$ROOT/tests/adb/lock.sh"

serial="$("$ADB_LOCK" adb devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$serial" ] || { echo "ERROR: no Android device attached" >&2; exit 2; }
adb_run() { "$ADB_LOCK" adb -s "$serial" "$@"; }

req_id="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
adb_run shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver -a dev.awg.suite.ctrl --es cmd net-audit --es req_id "$req_id" >/dev/null

python3 - "$ADB_LOCK" "$serial" "$req_id" <<'PY'
import json, re, subprocess, sys, time

adb_lock, serial, req_id = sys.argv[1], sys.argv[2], sys.argv[3]
pat = re.compile(r"NETAUDIT_CHUNK (\S+) (\d+)/(\d+) (.*)$")
deadline = time.monotonic() + 30.0
chunks, expected = {}, None

while time.monotonic() < deadline:
    out = subprocess.check_output([adb_lock, "adb", "-s", serial, "logcat", "-d", "-s", "AWGCTRL:I"], text=True, errors="replace")
    for line in out.splitlines():
        m = pat.search(line.replace("\r", ""))
        if not m or m.group(1) != req_id:
            continue
        idx, total, body = int(m.group(2)), int(m.group(3)), m.group(4)
        expected = total
        chunks[idx] = body
    if expected and len(chunks) >= expected:
        break
    time.sleep(0.4)

if not expected or len(chunks) != expected:
    print(f"ERROR: incomplete or missing net-audit response for req_id={req_id} ({len(chunks)}/{expected})", file=sys.stderr)
    sys.exit(1)

raw = "".join(chunks[i] for i in range(1, expected + 1))
data = json.loads(raw)
if not data.get("ok"):
    print(f"ERROR: net-audit failed: {data.get('error', 'unknown')}", file=sys.stderr)
    sys.exit(1)

print(f"Status: {data.get('status')} | VPN: {data.get('vpn_active')} ({data.get('active')}) | ruBypass: {data.get('ru_bypass')}")
print(f"Claude Code Readiness: {data.get('claude_score')}/100 [{data.get('claude_status')}] - {data.get('claude_summary')}")
for sec in data.get("sections", []):
    print(f"\n== {sec.get('id', '').upper()} ==")
    for item in sec.get("items", []):
        print(f"  [{item.get('status')}] {item.get('key')}: {item.get('detail')}")
PY
