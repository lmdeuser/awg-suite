#!/usr/bin/env bash
# Idempotent ADB device provisioner with snapshot/restore (SPEC 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PKG="dev.awg.suite"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

APK=""; NO_INSTALL=0; NO_ALWAYS_ON=0; DO_RESTORE=0; STATE_FILE=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --apk) APK="${2:?missing --apk value}"; shift 2 ;;
        --no-install) NO_INSTALL=1; shift ;;
        --no-always-on) NO_ALWAYS_ON=1; shift ;;
        --restore) DO_RESTORE=1; shift ;;
        --state-file) STATE_FILE="${2:?missing --state-file value}"; shift 2 ;;
        *) echo "usage: $0 [--apk PATH] [--no-install] [--no-always-on] [--restore] [--state-file PATH]" >&2; exit 1 ;;
    esac
done

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP: no device attached"; exit 2; }
SERIAL="$(adb_run get-serialno | tr -d '\r')"
STATE_FILE="${STATE_FILE:-/var/tmp/awg-suite-adb-state-${SERIAL}.env}"

read_setting() { adb_run shell settings get "$1" "$2" | tr -d '\r'; }
restore_setting() {
    local ns="$1" key="$2" val="$3"
    if [ -z "$val" ] || [ "$val" = "null" ]; then
        adb_run shell settings delete "$ns" "$key" >/dev/null
    else
        adb_run shell settings put "$ns" "$key" "$val"
    fi
}

if [ "$DO_RESTORE" -eq 1 ]; then
    [ -f "$STATE_FILE" ] || { echo "FAIL: missing state file $STATE_FILE" >&2; exit 1; }
    # shellcheck source=/dev/null
    source "$STATE_FILE"
    restore_setting secure always_on_vpn_app "${SNAP_ALWAYS_ON_VPN_APP:-null}"
    restore_setting secure always_on_vpn_lockdown "${SNAP_ALWAYS_ON_VPN_LOCKDOWN:-null}"
    restore_setting global private_dns_mode "${SNAP_PRIVATE_DNS_MODE:-null}"
    restore_setting global private_dns_specifier "${SNAP_PRIVATE_DNS_SPECIFIER:-null}"
    restore_setting global captive_portal_mode "${SNAP_CAPTIVE_PORTAL_MODE:-null}"
    rm -f -- "$STATE_FILE"
    echo "RESTORE_OK serial=$SERIAL always_on_vpn_app=$(read_setting secure always_on_vpn_app) always_on_vpn_lockdown=$(read_setting secure always_on_vpn_lockdown) private_dns_mode=$(read_setting global private_dns_mode) private_dns_specifier=$(read_setting global private_dns_specifier) captive_portal_mode=$(read_setting global captive_portal_mode)"
    exit 0
fi

if [ "$NO_INSTALL" -eq 0 ] && [ -z "$APK" ]; then
    AWG_BUILD_ROOT="${AWG_BUILD_ROOT:-/var/tmp/awg-suite-gradle}"
    for cand in \
        "$AWG_BUILD_ROOT/build/app/outputs/apk/asan/app-asan.apk" \
        "$AWG_BUILD_ROOT/build/app/outputs/apk/debug/app-debug.apk" \
        "$ROOT/app/app/build/outputs/apk/asan/app-asan.apk" \
        "$ROOT/app/app/build/outputs/apk/debug/app-debug.apk"; do
        [ -f "$cand" ] && { APK="$cand"; break; }
    done
    [ -n "$APK" ] || { echo "FAIL: no APK found (checked asan/debug)" >&2; exit 1; }
fi

if [ ! -f "$STATE_FILE" ]; then
    mkdir -p "$(dirname "$STATE_FILE")"
    SNAP_ALWAYS_ON_VPN_APP="$(read_setting secure always_on_vpn_app)"
    SNAP_ALWAYS_ON_VPN_LOCKDOWN="$(read_setting secure always_on_vpn_lockdown)"
    SNAP_PRIVATE_DNS_MODE="$(read_setting global private_dns_mode)"
    SNAP_PRIVATE_DNS_SPECIFIER="$(read_setting global private_dns_specifier)"
    SNAP_CAPTIVE_PORTAL_MODE="$(read_setting global captive_portal_mode)"
    SNAP_WIFI_ENABLED="0"
    if adb_run shell cmd wifi status | grep -q "Wifi is enabled"; then SNAP_WIFI_ENABLED="1"; fi
    cat > "$STATE_FILE" <<EOF
SNAP_ALWAYS_ON_VPN_APP=$(printf '%q' "$SNAP_ALWAYS_ON_VPN_APP")
SNAP_ALWAYS_ON_VPN_LOCKDOWN=$(printf '%q' "$SNAP_ALWAYS_ON_VPN_LOCKDOWN")
SNAP_PRIVATE_DNS_MODE=$(printf '%q' "$SNAP_PRIVATE_DNS_MODE")
SNAP_PRIVATE_DNS_SPECIFIER=$(printf '%q' "$SNAP_PRIVATE_DNS_SPECIFIER")
SNAP_CAPTIVE_PORTAL_MODE=$(printf '%q' "$SNAP_CAPTIVE_PORTAL_MODE")
SNAP_WIFI_ENABLED=$(printf '%q' "$SNAP_WIFI_ENABLED")
EOF
    echo "SNAPSHOT serial=$SERIAL always_on_vpn_app=$SNAP_ALWAYS_ON_VPN_APP always_on_vpn_lockdown=$SNAP_ALWAYS_ON_VPN_LOCKDOWN private_dns_mode=$SNAP_PRIVATE_DNS_MODE private_dns_specifier=$SNAP_PRIVATE_DNS_SPECIFIER captive_portal_mode=$SNAP_CAPTIVE_PORTAL_MODE wifi_enabled=$SNAP_WIFI_ENABLED"
fi

adb_run shell input keyevent KEYCODE_WAKEUP
# With a v4 sidecar, incremental installs on V Max Play crash ASan at the JNI boundary.
[ "$NO_INSTALL" -eq 1 ] || adb_run install --no-incremental -r "$APK"
adb_run shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS
adb_run shell pm grant "$PKG" android.permission.ACCESS_FINE_LOCATION
adb_run shell pm grant "$PKG" android.permission.WRITE_SECURE_SETTINGS
adb_run shell appops set --user 0 "$PKG" android:mock_location allow
adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow
vpn_op="$(adb_run shell appops get --user 0 "$PKG" ACTIVATE_VPN | tr -d '\r')"
printf '%s\n' "$vpn_op" | grep -qE 'ACTIVATE_VPN: allow|allow' || { echo "FAIL: ACTIVATE_VPN not allowed: $vpn_op" >&2; exit 1; }
echo "ACTIVATE_VPN_GRANT utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) method=appops package=$PKG"
adb_run shell settings put global private_dns_mode off
adb_run shell settings put global captive_portal_mode 0
adb_run shell settings put global wifi_scan_always_enabled 0
adb_run shell settings put global ble_scan_always_enabled 0
adb_run shell dumpsys deviceidle whitelist +"$PKG" >/dev/null
adb_run shell dumpsys duraspeed addwhitelist "$PKG" >/dev/null 2>&1 || true
if [ "$NO_ALWAYS_ON" -eq 0 ]; then
    adb_run shell settings put secure always_on_vpn_app "$PKG"
    adb_run shell settings put secure always_on_vpn_lockdown 1
fi
echo "PROVISION_OK serial=$SERIAL pkg=$PKG always_on=$((1 - NO_ALWAYS_ON))"
