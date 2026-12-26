#!/usr/bin/env bash
# T15: app-visible mock position inside jitter_radius of target and countries agree (SPEC 12, 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T15: no device attached"; exit 2; }
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd geo --es op stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 40); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done; return 1
}
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd geo --es op set --es coords "52.3676,4.9041" --es country NL --es mode warn >/dev/null
g_res="$(await_ctrl geo || true)"
[ -n "$g_res" ] || { echo "FAIL T15 ($TRUST_LABEL): missing geo set response" >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$g_res" "$TRUST_LABEL" <<'PY'
import json, math, sys
g, trust = json.loads(sys.argv[1]), sys.argv[2]
if not g.get("ok") or not g.get("geo_active") or g.get("geo_country") != "NL":
    print(f"FAIL T15 ({trust}): geo set/country failed: {g}", file=sys.stderr); sys.exit(1)
lat, lon = float(g.get("lat") or 0.0), float(g.get("lon") or 0.0)
dlat, dlon = math.radians(lat - 52.3676), math.radians(lon - 4.9041)
a = math.sin(dlat/2)**2 + math.cos(math.radians(52.3676))*math.cos(math.radians(lat))*math.sin(dlon/2)**2
dist = 2 * 6371000 * math.asin(min(1.0, math.sqrt(a)))
if dist > 30.0:
    print(f"FAIL T15 ({trust}): distance {dist:.2f}m > 30m ({lat},{lon})", file=sys.stderr); sys.exit(1)
print(f"PASS T15 ({trust}): country=NL dist={dist:.2f}m <= 30m")
PY
