#!/usr/bin/env bash
# T9: ru-refresh (8 gates, base & merged >= 1000, sha256) and --expected-sha256 rollback (SPEC 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T9: no device attached"; exit 2; }

await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 60); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.3
    done
    return 1
}

# Gate 1: non-HTTPS and non-allowlisted URLs must be rejected immediately.
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd ru-refresh --es url "http://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone" >/dev/null
rej_http="$(await_ctrl ru-refresh || true)"

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd ru-refresh --es url "https://example.com/ru-aggregated.zone" >/dev/null
rej_host="$(await_ctrl ru-refresh || true)"

# Real HTTPS fetch from ipdeny.com + atomic publish + .bak rotation.
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd ru-refresh >/dev/null
r1="$(await_ctrl ru-refresh || true)"
[ -n "$r1" ] || { echo "FAIL T9 ($TRUST_LABEL): missing first ru-refresh response" >&2; exit 1; }

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd ru-refresh >/dev/null
r2="$(await_ctrl ru-refresh || true)"
[ -n "$r2" ] || { echo "FAIL T9 ($TRUST_LABEL): missing second ru-refresh response" >&2; exit 1; }

sha2="$(PYTHONDONTWRITEBYTECODE=1 python3 -B - "$r2" <<'PY'
import json, sys
print(json.loads(sys.argv[1]).get("new_sha256", ""))
PY
)"
[ -n "$sha2" ] || { echo "FAIL T9 ($TRUST_LABEL): empty new_sha256 in second ru-refresh ($r2)" >&2; exit 1; }

# Rollback with mismatched expected_sha256 must fail closed.
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd ru-rollback --es expected_sha256 "0000000000000000000000000000000000000000000000000000000000000000" >/dev/null
rb_bad="$(await_ctrl ru-rollback || true)"

# Rollback with exact expected_sha256 must succeed.
adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd ru-rollback --es expected_sha256 "$sha2" >/dev/null
rb_ok="$(await_ctrl ru-rollback || true)"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$rej_http" "$rej_host" "$r1" "$r2" "$rb_bad" "$rb_ok" "$TRUST_LABEL" <<'PY'
import json, sys
rej_http, rej_host, r1, r2, rb_bad, rb_ok = (json.loads(a) for a in sys.argv[1:7])
trust = sys.argv[7]
errs = []
if rej_http.get("ok") is not False: errs.append("http url not rejected")
if rej_host.get("ok") is not False: errs.append("non-allowlist host not rejected")
for tag, obj in (("r1", r1), ("r2", r2)):
    if obj.get("ok") is not True: errs.append(f"{tag} failed: {obj.get('error')}")
    if int(obj.get("base_count", 0)) < 1000: errs.append(f"{tag} base_count<1000")
    if int(obj.get("merged_count", 0)) < 1000: errs.append(f"{tag} merged_count<1000")
    if len(str(obj.get("new_sha256", ""))) != 64: errs.append(f"{tag} missing sha256")
if rb_bad.get("ok") is not False: errs.append("mismatched expected_sha256 rollback was not refused")
if rb_ok.get("ok") is not True or len(str(rb_ok.get("restored_sha256", ""))) != 64:
    errs.append(f"matching expected_sha256 rollback failed: {rb_ok}")
if errs:
    print(f"FAIL T9 ({trust}): {'; '.join(errs)}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T9 ({trust}): ru-refresh base={r2['base_count']} merged={r2['merged_count']} sha={r2['new_sha256'][:12]} rollback=ok")
PY
