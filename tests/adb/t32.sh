#!/usr/bin/env bash
# Replay the synthetic QR from the host suite through the debug receiver.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
matrix="$(sed -nE 's/^"([.#]{73})",?$/\1/p' "$ROOT/tests/host/awg/test_qr_decoder.cpp" | tr -d '\n' | tr '.#' '01')"
[[ ${#matrix} == 5329 ]] || { echo "FAIL T32: invalid QR fixture"; exit 1; }
response="$("$ADB_LOCK" adb shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver \
    -a dev.awg.suite.ctrl --es cmd profile-self-test --es matrix "$matrix")"
if ! grep -Eq 'Broadcast completed: result=32([^0-9]|$)' <<<"$response"; then
    echo "FAIL T32: profile self-test did not complete successfully" >&2
    exit 1
fi
echo "PASS T32: conf, VPN v1/v2, backup, rejection cases and QR"
