#!/usr/bin/env bash
# Offline Captcha SVG activity acceptance (no provider request).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP: no device attached"; exit 2; }
TITLE=$'\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430'
SUBMIT=$'\u041f\u0440\u043e\u0434\u043e\u043b\u0436\u0438\u0442\u044c'
cleanup() {
    adb_run shell input keyevent KEYCODE_BACK >/dev/null 2>&1 || true
    adb_run shell rm -f /data/local/tmp/awg-captcha.xml >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
SVG_B64='PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxMjAiIGhlaWdodD0iNDAiPjx0ZXh0IHg9IjQiIHk9IjI1Ij4xMjM0PC90ZXh0Pjwvc3ZnPg=='
adb_run shell am start -W -n dev.awg.suite/.gateway.subscription.CaptchaActivity \
    --es captcha_id cap-1 --es captcha_image "$SVG_B64" >/dev/null
found=0
for _ in $(seq 1 20); do
    if adb_run shell uiautomator dump /data/local/tmp/awg-captcha.xml >/dev/null 2>&1; then
        if adb_run shell cat /data/local/tmp/awg-captcha.xml | grep -q "$SUBMIT"; then
            found=1
            break
        fi
    fi
    sleep 0.25
done
if [ "$found" -ne 1 ]; then
    echo "FAIL Captcha UI: offline SVG activity did not render" >&2
    adb_run shell cat /data/local/tmp/awg-captcha.xml || true
    exit 1
fi
adb_run shell cat /data/local/tmp/awg-captcha.xml | grep -q "$TITLE" || { echo "FAIL Captcha UI: missing title" >&2; exit 1; }
echo "PASS Captcha UI: offline SVG, ru-RU title and submit"
