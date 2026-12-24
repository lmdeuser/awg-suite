#!/usr/bin/env bash
# T35: Premium country switch -> Fake GPS + consistency + ru-RU AMOLED Panels 1-2.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP: no device attached"; exit 2; }

SHOT_DIR="${T35_SCREENSHOT_DIR:-$ROOT/reports}"
mkdir -p "$SHOT_DIR"
ORIG_ACCEL="$(adb_run shell settings get system accelerometer_rotation 2>/dev/null | tr -d '\r' || true)"
ORIG_ROT="$(adb_run shell settings get system user_rotation 2>/dev/null | tr -d '\r' || true)"

cleanup() {
    set +e
    if [ -n "$ORIG_ACCEL" ] && [ "$ORIG_ACCEL" != "null" ]; then
        adb_run shell settings put system accelerometer_rotation "$ORIG_ACCEL" >/dev/null 2>&1
    fi
    if [ -n "$ORIG_ROT" ] && [ "$ORIG_ROT" != "null" ]; then
        adb_run shell settings put system user_rotation "$ORIG_ROT" >/dev/null 2>&1
    fi
    adb_run shell rm -f /data/local/tmp/awg-t35-home.xml /data/local/tmp/awg-t35-servers.xml /data/local/tmp/awg-t35-shot.png >/dev/null 2>&1
    adb_run shell input keyevent KEYCODE_HOME >/dev/null 2>&1
    adb_run shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver -a dev.awg.suite.ctrl \
        --es cmd sub-revoke --ez offline_stub true >/dev/null 2>&1
    adb_run shell rm -f /data/data/dev.awg.suite/shared_prefs/awg_sub_ui_stub.xml >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

fail() { echo "FAIL T35: $*" >&2; exit 1; }

assert_has() {
    local hay="$1"; shift
    local pat
    for pat in "$@"; do
        grep -qF -- "$pat" <<<"$hay" || fail "missing '$pat' in: $hay"
    done
}

ctrl_cmd() {
    local cmd="$1"; shift
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver -a dev.awg.suite.ctrl \
        --es cmd "$cmd" "$@" >/dev/null
    local i line=""
    for i in $(seq 1 30); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"$cmd\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "$line"; return 0; }
        sleep 0.25
    done
    return 1
}

dump_ui() {
    local tab="$1" remote="$2" marker="$3" xml="" i
    adb_run shell am start -S -W -n dev.awg.suite/.MainActivity \
        --ez preview_fixture true --es initial_tab "$tab" >/dev/null
    for i in $(seq 1 20); do
        if adb_run shell uiautomator dump "$remote" >/dev/null 2>&1; then
            xml="$(adb_run shell cat "$remote" | tr -d '\r' || true)"
            if grep -qF -- "$marker" <<<"$xml"; then
                printf '%s' "$xml"
                return 0
            fi
        fi
        sleep 0.25
    done
    printf '%s' "$xml"
    return 1
}

capture_shot() {
    local out="$SHOT_DIR/$1"
    adb_run shell screencap -p /data/local/tmp/awg-t35-shot.png >/dev/null 2>&1 || true
    adb_run pull /data/local/tmp/awg-t35-shot.png "$out" >/dev/null 2>&1 || true
    [ -s "$out" ] || rm -f "$out"
}

line="$(ctrl_cmd sub-refresh --ez offline_stub true)" || fail "sub-refresh no logcat"
assert_has "$line" '"ok":true' '"countries":52' '"active_devices":3' '"max_devices":7'

line="$(ctrl_cmd sub-switch --es country NL --ez offline_stub true --ez geo_enable true --es mode warn)" || fail "sub-switch NL no logcat"
assert_has "$line" '"ok":true' '"country":"NL"' '"geo_place_id":"nl-ams"' '"geo_applied":true'

loc_dump="$(adb_run shell dumpsys location | tr -d '\r' || true)"
grep -qi "gps" <<<"$loc_dump" || fail "dumpsys location missing gps"
grep -qi "network" <<<"$loc_dump" || fail "dumpsys location missing network"
grep -qi "fused" <<<"$loc_dump" || fail "dumpsys location missing fused"
grep -qF "52.3" <<<"$loc_dump" || fail "dumpsys location missing NL lat 52.3"

line="$(ctrl_cmd sub-switch --es country DE --ez offline_stub true --ez geo_enable true --es mode enforce --ef tz_offset 9.0 --es locale ja-JP)" || fail "sub-switch DE mismatch no logcat"
assert_has "$line" '"ok":false' '"consistency_ok":false' '"geo_applied":false'

line="$(ctrl_cmd sub-switch --es country DE --ez offline_stub true --ez geo_enable true --es mode enforce --ef tz_offset 1.0 --es locale de-DE)" || fail "sub-switch DE ok no logcat"
assert_has "$line" '"ok":true' '"country":"DE"' '"geo_place_id":"de-fra"' '"consistency_ok":true'

line="$(ctrl_cmd sub-status --ez offline_stub true)" || fail "sub-status no logcat"
assert_has "$line" '"ok":true' '"country":"DE"' '"geo_place_id":"de-fra"' '"geo_active":true'
if grep -qE '"private_key"|"api_key"' <<<"$line"; then
    fail "secret field exposed in sub-status"
fi

line="$(ctrl_cmd sub-revoke --ez offline_stub true)" || fail "sub-revoke no logcat"
assert_has "$line" '"ok":true' '"revoked":true' '"geo_active":false'

adb_run shell settings put system accelerometer_rotation 0 >/dev/null
adb_run shell settings put system user_rotation 0 >/dev/null

RU_CONN=$'\u041f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u043e'
RU_NL=$'\u041d\u0438\u0434\u0435\u0440\u043b\u0430\u043d\u0434\u044b'
RU_AMS=$'\u0410\u043c\u0441\u0442\u0435\u0440\u0434\u0430\u043c'
RU_MS=$'\u043c\u0441'
RU_MBPS=$'\u041c\u0431\u0438\u0442/\u0441'
RU_HOME=$'\u0413\u043b\u0430\u0432\u043d\u0430\u044f'
RU_SERVERS=$'\u0421\u0435\u0440\u0432\u0435\u0440\u044b'
RU_ROUTES=$'\u041c\u0430\u0440\u0448\u0440\u0443\u0442\u044b'
RU_PROT=$'\u0417\u0430\u0449\u0438\u0442\u0430'
RU_SET=$'\u041d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438'
RU_SEARCH=$'\u041f\u043e\u0438\u0441\u043a \u0441\u0442\u0440\u0430\u043d\u044b'
RU_ALL=$'\u0412\u0441\u0435'
RU_FAV=$'\u0418\u0437\u0431\u0440\u0430\u043d\u043d\u043e\u0435'
RU_MINE=$'\u041c\u043e\u0438'
RU_DE=$'\u0413\u0435\u0440\u043c\u0430\u043d\u0438\u044f'
RU_FI=$'\u0424\u0438\u043d\u043b\u044f\u043d\u0434\u0438\u044f'
RU_US=$'\u0421\u0428\u0410'

home_xml="$(dump_ui home /data/local/tmp/awg-t35-home.xml "$RU_CONN")" || fail "Panel 1 did not render"
assert_has "$home_xml" "AWG Suite" "$RU_CONN" "01:24:36" "$RU_NL" "$RU_AMS" \
    "34 $RU_MS" "84 $RU_MBPS" "12 $RU_MBPS" "$RU_HOME" "$RU_SERVERS" "$RU_ROUTES" "$RU_PROT" "$RU_SET"
capture_shot screen-m2b-004-panel1-home.png

servers_xml="$(dump_ui servers /data/local/tmp/awg-t35-servers.xml "$RU_SEARCH")" || fail "Panel 2 did not render"
assert_has "$servers_xml" "$RU_SERVERS" "$RU_SEARCH" "$RU_ALL" "$RU_FAV" "$RU_MINE" \
    "$RU_NL" "$RU_DE" "$RU_FI" "$RU_US" "124 $RU_MS"
capture_shot screen-m2b-004-panel2-servers.png

echo "PASS T35: sub-* ctrl, Fake GPS binding/consistency, and AMOLED Panels 1-2"
