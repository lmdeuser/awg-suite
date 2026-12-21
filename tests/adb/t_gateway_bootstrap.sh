#!/usr/bin/env bash
# Provision a synthetic Gateway config through ADB and verify real KeyStore storage.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP: no device attached"; exit 2; }
TMP="$(mktemp -d /var/tmp/awg-suite-gateway-bootstrap.XXXXXX)"
cleanup() {
    set +e
    adb_run shell run-as dev.awg.suite rm -f files/gateway-bootstrap-input.json >/dev/null 2>&1
    adb_run shell rm -f /data/local/tmp/awg-gateway-bootstrap.json >/dev/null 2>&1
    rm -rf -- "$TMP"
}
trap cleanup EXIT INT TERM
cat > "$TMP/config.json" <<'EOF'
{"gateway_endpoint":"https://api.example.com","public_key_pem":"-----BEGIN PUBLIC KEY-----\nAQIDBA==\n-----END PUBLIC KEY-----","s3_primary_endpoints":[],"s3_fallback_endpoints":[]}
EOF
adb_run push "$TMP/config.json" /data/local/tmp/awg-gateway-bootstrap.json >/dev/null
adb_run shell run-as dev.awg.suite cp /data/local/tmp/awg-gateway-bootstrap.json files/gateway-bootstrap-input.json
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver -a dev.awg.suite.ctrl --es cmd gateway-self-test >/dev/null
line=""
for _ in $(seq 1 20); do
    line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"gateway-self-test"' | tail -n1 || true)"
    [ -n "$line" ] && break
    sleep 0.25
done
if ! grep -q '"ok":true' <<<"$line" || ! grep -q '"secrets":4' <<<"$line"; then
    echo "FAIL Gateway bootstrap: ${line:-<empty>}" >&2
    exit 1
fi
echo "$line"
for name in gateway-config.json gateway-api-key.enc gateway-header-protection-key.enc gateway-cached-config.enc gateway-proxy-state.enc; do
    if adb_run shell run-as dev.awg.suite test -e "files/selftest-gateway/ipc/$name"; then
        echo "FAIL Gateway bootstrap: synthetic artifact remains: $name" >&2
        exit 1
    fi
done
if adb_run shell run-as dev.awg.suite test -e files/selftest-gateway; then
    echo "FAIL Gateway bootstrap: selftest sandbox remains" >&2
    exit 1
fi
echo "PASS Gateway bootstrap: ADB JSON, filesDir and AndroidKeyStore"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver -a dev.awg.suite.ctrl --es cmd gateway-transport-self-test >/dev/null
transport_line=""
for _ in $(seq 1 20); do
    transport_line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"gateway-transport-self-test"' | tail -n1 || true)"
    [ -n "$transport_line" ] && break
    sleep 0.25
done
if ! grep -q '"ok":true' <<<"$transport_line" || ! grep -q '"protected_fds":[1-9]' <<<"$transport_line" ||
    ! grep -q '"state_roundtrip":true' <<<"$transport_line" ||
    ! grep -q '"abi_roundtrip":true' <<<"$transport_line" ||
    ! grep -q '"setsocknetwork_skipped":false' <<<"$transport_line"; then
    echo "FAIL Gateway transport: ${transport_line:-<empty>}" >&2
    exit 1
fi
echo "$transport_line"
echo "PASS Gateway transport: protected loopback dial and proxy state"
