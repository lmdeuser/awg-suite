#!/usr/bin/env bash
# On-device verification of docs/api-contracts.md rows via ApiContractProbe (M0-007).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T_API_CONTRACTS: no device attached"; exit 2; }

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
vpn_op="$(adb_run shell appops get --user 0 "$PKG" ACTIVATE_VPN | tr -d '\r')"
printf '%s\n' "$vpn_op" | grep -qE 'ACTIVATE_VPN: allow|allow' || {
    echo "FAIL T_API_CONTRACTS: ACTIVATE_VPN not granted ($vpn_op)" >&2
    exit 1
}

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.probe.ApiContractProbe" -a "$PKG.api_probe" --es trust "$TRUST_LABEL" >/dev/null

probe_line=""
for _ in $(seq 1 25); do
    probe_line="$(adb_run logcat -d -s AWGPROBE:I | tr -d '\r' | grep 'AWGPROBE' | grep '{' | tail -n1 || true)"
    [ -n "$probe_line" ] && break
    sleep 0.3
done

if [ -z "$probe_line" ]; then
    echo "FAIL T_API_CONTRACTS: no AWGPROBE line emitted (trust=$TRUST_LABEL)" >&2
    exit 1
fi

echo "$probe_line"
json_payload="${probe_line#*AWGPROBE*: }"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$json_payload" "$TRUST_LABEL" <<'PY'
import json
import sys

obj = json.loads(sys.argv[1])
trust = sys.argv[2]
required_true = [
    "ok",
    "fgs_special_use_ok",
    "vpn_prepare_null",
    "exclude_route_ok",
    "vpn_establish_ok",
    "location_extras_ok",
    "provider_properties_ok",
    "mock_location_ok",
    "tee_fallback_ok",
    "cipher_roundtrip_ok",
    "ipc_roundtrip_ok",
    "tile_service_ok",
]
bad = [k for k in required_true if obj.get(k) is not True]
if obj.get("setsocknetwork_rc") != 0:
    bad.append(f"setsocknetwork_rc={obj.get('setsocknetwork_rc')}")
if not obj.get("active_net_handle"):
    bad.append("active_net_handle=0")
if int(obj.get("owner_uid_self", -1)) <= 0:
    bad.append(f"owner_uid_self={obj.get('owner_uid_self')}")
elif int(obj.get("owner_uid_tun", -1)) != int(obj.get("owner_uid_self", -1)):
    bad.append(f"owner_uid_tun={obj.get('owner_uid_tun')}!=self({obj.get('owner_uid_self')})")
if bad:
    print(f"FAIL T_API_CONTRACTS ({trust}): {', '.join(bad)}")
    sys.exit(1)
print(f"PASS T_API_CONTRACTS ({trust}): owner_uid_vpn={obj.get('owner_uid_vpn')} owner_uid_tun={obj.get('owner_uid_tun')} owner_uid_self={obj.get('owner_uid_self')} strongbox_unavail={obj.get('strongbox_unavailable')} cipher_ok={obj.get('cipher_roundtrip_ok')} ipc_ok={obj.get('ipc_roundtrip_ok')} net_handle={obj.get('active_net_handle')}")
PY
pkg_dump="$(adb_run shell dumpsys package "$PKG" | tr -d '\r')"
printf '%s\n' "$pkg_dump" | grep -q 'AwgTileService' || {
    echo "FAIL T_API_CONTRACTS ($TRUST_LABEL): AwgTileService missing in dumpsys package" >&2
    exit 1
}
printf '%s\n' "$pkg_dump" | grep -q 'BIND_QUICK_SETTINGS_TILE' || {
    echo "FAIL T_API_CONTRACTS ($TRUST_LABEL): BIND_QUICK_SETTINGS_TILE missing in dumpsys package" >&2
    exit 1
}
echo "PASS T_TILE_SERVICE ($TRUST_LABEL): AwgTileService registered with BIND_QUICK_SETTINGS_TILE"
