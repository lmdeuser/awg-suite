#!/usr/bin/env bash
# Device acceptance matrix runner (SPEC 16). All device calls via tests/adb/lock.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_MODE="trusted"; APK=""; NO_INSTALL=0; NO_ALWAYS_ON=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --trust) TRUST_MODE="${2:?missing --trust value}"; shift 2 ;;
        --apk) APK="${2:?missing --apk value}"; shift 2 ;;
        --no-install) NO_INSTALL=1; shift ;;
        --no-always-on) NO_ALWAYS_ON=1; shift ;;
        *) echo "usage: $0 [--trust trusted|untrusted|untrusted-wifi|both] [--apk PATH] [--no-install] [--no-always-on]" >&2; exit 1 ;;
    esac
done
case "$TRUST_MODE" in
    trusted|untrusted|untrusted-wifi) CLASSES=("$TRUST_MODE") ;;
    both) CLASSES=(trusted untrusted) ;;
    *) echo "FAIL: invalid --trust '$TRUST_MODE'" >&2; exit 1 ;;
esac

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP: no device attached"; exit 2; }
if [ -z "$APK" ]; then
    AWG_BUILD_ROOT="${AWG_BUILD_ROOT:-/var/tmp/awg-suite-gradle}"
    for c in \
        "$AWG_BUILD_ROOT/build/app/outputs/apk/asan/app-asan.apk" \
        "$AWG_BUILD_ROOT/build/app/outputs/apk/debug/app-debug.apk" \
        "$ROOT/app/app/build/outputs/apk/asan/app-asan.apk" \
        "$ROOT/app/app/build/outputs/apk/debug/app-debug.apk"; do
        [ -f "$c" ] && { APK="$c"; break; }
    done
fi

TRUST_ROOT="$ROOT"
# shellcheck source=/dev/null
source "$ROOT/tests/adb/trust_lib.sh"

TMP="$(mktemp -d /var/tmp/awg-suite-adb-run.XXXXXX)"
STATE_FILE="$TMP/state.env"; ORIG_WIFI=""
cleanup() {
    set +e
    [ -n "$ORIG_WIFI" ] && trust_restore_wifi "$ORIG_WIFI"
    [ -f "$STATE_FILE" ] && "$ROOT/tests/adb/provision.sh" --restore --state-file "$STATE_FILE"
    rm -rf -- "$TMP"
}
trap cleanup EXIT INT TERM

mkdir -p "$ROOT/reports"
LOG="$ROOT/reports/adb-$(date -u +%Y%m%dT%H%M%SZ).log"
[ ! -e "$LOG" ] || LOG="$ROOT/reports/adb-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
PREV_GREEN=""
for f in $(ls -1t "$ROOT/reports"/adb-*.log 2>/dev/null || true); do
    grep -q '^MATRIX_VERDICT=PASS$' "$f" && ! grep -q '^FAIL ' "$f" && { PREV_GREEN="$f"; break; }
done
log_line() { printf '%s\n' "$1" | tee -a "$LOG"; }

ORIG_WIFI="$(trust_snapshot_wifi)"
prov_args=(--state-file "$STATE_FILE")
[ -n "$APK" ] && prov_args+=(--apk "$APK")
[ "$NO_INSTALL" -eq 1 ] && prov_args+=(--no-install)
[ "$NO_ALWAYS_ON" -eq 1 ] && prov_args+=(--no-always-on)
"$ROOT/tests/adb/provision.sh" "${prov_args[@]}" | tee -a "$LOG"

MATRIX_FAIL=0
for cls in "${CLASSES[@]}"; do
    trust_enter "$cls" | tee -a "$LOG"
    if "$ROOT/tests/adb/t31.sh" ${APK:+"$APK"} | tee -a "$LOG"; then log_line "PASS ${cls}:T31"; else log_line "FAIL ${cls}:T31"; MATRIX_FAIL=1; fi

    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n dev.awg.suite/.ctrl.AwgCtrlReceiver -a dev.awg.suite.ctrl --es cmd status | tee -a "$LOG"
    ctrl_line=""
    for _ in 1 2 3 4 5; do
        ctrl_line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep '"cmd":"status"' | tail -n1 || true)"
        [ -n "$ctrl_line" ] && break; sleep 0.2
    done
    if printf '%s\n' "$ctrl_line" | grep -q '"ok":true'; then
        log_line "$ctrl_line"; log_line "PASS ${cls}:CTRL_STATUS"
    else
        log_line "AWGCTRL_MISSING=${ctrl_line:-<empty>}"; log_line "FAIL ${cls}:CTRL_STATUS"; MATRIX_FAIL=1
    fi

    if [ -x "$ROOT/tests/adb/t_api_contracts.sh" ]; then
        if "$ROOT/tests/adb/t_api_contracts.sh" "$cls" | tee -a "$LOG"; then
            log_line "PASS ${cls}:API_CONTRACTS"
        else
            log_line "FAIL ${cls}:API_CONTRACTS"; MATRIX_FAIL=1
        fi
    fi

    for t in t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11 t12 t13 t14 t15 t16 t17 t18 t19 t20 t21 t22 t26 t27 t_gateway_bootstrap t34 t_captcha_ui t35 t32 t33 t36 t_m8_transports t_m8_double_vpn t_m9_https; do
        u="${t^^}"
        if [ -x "$ROOT/tests/adb/${t}.sh" ]; then
            set +e
            "$ROOT/tests/adb/${t}.sh" "$cls" | tee -a "$LOG"
            trc=${PIPESTATUS[0]}
            set -e
            case "$trc" in
                0) log_line "PASS ${cls}:${u}" ;;
                2)
                    if [ "$t" = "t26" ] && [ "$cls" = "untrusted" ]; then
                        log_line "FAIL ${cls}:${u}"
                        MATRIX_FAIL=1
                    else
                        log_line "NA ${cls}:${u}"
                    fi
                    ;;
                *) log_line "FAIL ${cls}:${u}"; MATRIX_FAIL=1 ;;
            esac
        fi
    done
done

if [ -x "$ROOT/tests/adb/t24.sh" ]; then
    t24_args=()
    [[ "$APK" == *asan* ]] && t24_args+=(--asan-allow)
    if "$ROOT/tests/adb/t24.sh" "${t24_args[@]}" | tee -a "$LOG"; then
        log_line "PASS T24"
    else
        log_line "FAIL T24"; MATRIX_FAIL=1
    fi
fi

if [ -x "$ROOT/tests/adb/t28.sh" ]; then
    if "$ROOT/tests/adb/t28.sh" | tee -a "$LOG"; then
        log_line "PASS T28"
    else
        log_line "FAIL T28"; MATRIX_FAIL=1
    fi
fi

if [ -n "$PREV_GREEN" ]; then
    while IFS= read -r id; do
        [ -n "$id" ] && grep -qx "FAIL $id" "$LOG" && { log_line "REGRESSION PASS -> FAIL: $id (prev: $(basename "$PREV_GREEN"))"; MATRIX_FAIL=1; }
    done < <(awk '/^PASS / {print $2}' "$PREV_GREEN")
fi

[ "$MATRIX_FAIL" -eq 0 ] && { log_line "MATRIX_VERDICT=PASS"; exit 0; }
log_line "MATRIX_VERDICT=FAIL"; exit 1
