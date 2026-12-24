#!/usr/bin/env bash
# T34: subscription lifecycle with synthetic fixtures and real Android libsodium keys.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP: no device attached"; exit 2; }
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver -a dev.awg.suite.ctrl --es cmd subscription-self-test >/dev/null
line=""
for _ in $(seq 1 30); do
    line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"subscription-self-test"' | tail -n1 || true)"
    [ -n "$line" ] && break
    sleep 0.25
done
if ! grep -q '"ok":true' <<<"$line" || ! grep -q '"x25519":true' <<<"$line" ||
    ! grep -q '"tests":5' <<<"$line"; then
    echo "FAIL T34: ${line:-<empty>}" >&2
    exit 1
fi
echo "$line"
echo "PASS T34: subscription lifecycle and Android X25519"
