#!/usr/bin/env bash
# Trust-class network switching and verification helpers (all ADB via lock.sh).
set -euo pipefail

TRUST_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TRUST_ROOT="${TRUST_ROOT:-$(cd "$TRUST_LIB_DIR/../.." && pwd)}"
ADB_LOCK="${ADB_LOCK:-$TRUST_ROOT/tests/adb/lock.sh}"
TRUST_WAIT_TIMEOUT_SEC="${TRUST_WAIT_TIMEOUT_SEC:-30}"
TRUST_POLL_INTERVAL_SEC="${TRUST_POLL_INTERVAL_SEC:-1}"

trust_adb() { "$ADB_LOCK" adb "$@"; }

trust_snapshot_wifi() {
    if trust_adb shell cmd wifi status | grep -q "Wifi is enabled"; then
        echo "1"
    else
        echo "0"
    fi
}

active_network_summary() {
    trust_adb shell dumpsys connectivity | tr -d '\r' | awk '
        /Active default network:[[:space:]]*[0-9]+/ {
            s = $0
            sub(/.*Active default network:[[:space:]]*/, "", s)
            sub(/[^0-9].*/, "", s)
            def_id = s
        }
        def_id != "" && index($0, "network{" def_id "}") > 0 &&
        index($0, "InterfaceName:") > 0 && index($0, "Transports:") > 0 {
            iface = $0; sub(/.*InterfaceName:[[:space:]]*/, "", iface); sub(/[[:space:]}].*/, "", iface)
            tr = $0; sub(/.*Transports:[[:space:]]*/, "", tr); sub(/[[:space:]}].*/, "", tr)
            if (iface != "" && tr != "") { print def_id, iface, tr; exit 0 }
        }
    '
}

wait_for_transport() {
    local want="$1" max_polls="${TRUST_MAX_POLLS:-$TRUST_WAIT_TIMEOUT_SEC}" i=0 sum tr
    while [ "$i" -lt "$max_polls" ]; do
        sum="$(active_network_summary || true)"
        tr="${sum##* }"
        if [ -n "$sum" ] && [ "$tr" = "$want" ]; then
            echo "$sum"
            return 0
        fi
        i=$((i + 1))
        [ "$TRUST_POLL_INTERVAL_SEC" = "0" ] || sleep "$TRUST_POLL_INTERVAL_SEC"
    done
    echo "FAIL: timed out waiting for active transport=$want (last: ${sum:-none})" >&2
    return 1
}

trust_restore_wifi() {
    local orig="${1:-1}"
    if [ "$orig" = "1" ]; then
        trust_adb shell cmd wifi set-wifi-enabled enabled >/dev/null || return 1
        wait_for_transport WIFI >/dev/null || return 1
    else
        trust_adb shell cmd wifi set-wifi-enabled disabled >/dev/null || return 1
    fi
}

trust_enter() {
    local cls="$1" net=""
    trust_adb shell input keyevent KEYCODE_WAKEUP >/dev/null || return 1
    case "$cls" in
        trusted)
            trust_adb shell cmd wifi set-wifi-enabled enabled >/dev/null || return 1
            net="$(wait_for_transport WIFI)" || return 1
            ;;
        untrusted)
            trust_adb shell cmd wifi set-wifi-enabled disabled >/dev/null || return 1
            net="$(wait_for_transport CELLULAR)" || return 1
            ;;
        untrusted-wifi)
            net="$(active_network_summary || true)"
            [ "${net##* }" = "WIFI" ] || { echo "FAIL: untrusted-wifi requires active WIFI (got: ${net:-none})" >&2; return 1; }
            ;;
        *)
            echo "FAIL: invalid trust class: $cls (expected trusted|untrusted|untrusted-wifi)" >&2
            return 1
            ;;
    esac
    echo "TRUST_CLASS=$cls"
    echo "ACTIVE_NETWORK=$net"
}
