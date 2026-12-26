#!/usr/bin/env bash
# T18: geo favorites + GPX route playback + rapid re-apply across all 3 providers < 2s (SPEC 12, 16).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T18: no device attached"; exit 2; }
cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd geo --es op stop >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd geo --es op favorite-del --es place_id t18-fav >/dev/null 2>&1 || true
    adb_run shell "run-as $PKG rm -f files/t18.gpx" >/dev/null 2>&1 || true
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
    --es cmd geo --es op favorite-add --es place_id t18-fav --es name Berlin --es coords "52.5200,13.4050" --es country DE >/dev/null
fav_res="$(await_ctrl geo || true)"
[ -n "$fav_res" ] || { echo "FAIL T18 ($TRUST_LABEL): missing favorite-add response" >&2; exit 1; }
printf '<gpx><trk><trkseg><trkpt lat="52.5200" lon="13.4050"><ele>35</ele></trkpt><trkpt lat="52.5210" lon="13.4050"><ele>36</ele></trkpt></trkseg></trk></gpx>\n' | \
    adb_run shell "run-as $PKG sh -c 'mkdir -p files && cat > files/t18.gpx'"
t0="$(date +%s%3N)"
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd geo --es op route-start --es route_file t18.gpx --ef speed_mps 6.0 >/dev/null
rt_res="$(await_ctrl geo || true)"
[ -n "$rt_res" ] || { echo "FAIL T18 ($TRUST_LABEL): missing route-start response" >&2; exit 1; }
t1="$(date +%s%3N)"
elapsed_ms=$((t1 - t0))
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$fav_res" "$rt_res" "$elapsed_ms" "$TRUST_LABEL" <<'PY'
import json, sys
f, r, ms, trust = json.loads(sys.argv[1]), json.loads(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
errs = []
if not f.get("ok") or int(f.get("count", 0)) < 1: errs.append(f"favorite-add failed: {f}")
if not r.get("ok") or not r.get("route_active") or int(r.get("points", 0)) < 2: errs.append(f"route-start failed: {r}")
if ms > 2000: errs.append(f"reapply gap {ms}ms > 2000ms")
if errs:
    print(f"FAIL T18 ({trust}): {'; '.join(errs)}", file=sys.stderr); sys.exit(1)
print(f"PASS T18 ({trust}): fav=ok gpx_route_points={r['points']} apply_ms={ms}")
PY
