#!/usr/bin/env bash
# M9-001 + M9-002: Verify per-device 0600 HTTPS CA, banking/pinned bypasses, and local HTTPS MITM proxy on device.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }
TRUST_LABEL="${1:-trusted}"; PKG="dev.awg.suite"
attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T_M9_HTTPS: no device attached"; exit 2; }

cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
        --es cmd m9-https-ca-status --ez reset true >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 50); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.25
    done
    return 1
}

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd m9-https-ca-status >/dev/null
ca_res="$(await_ctrl m9-https-ca-status || true)"
[ -n "$ca_res" ] || { echo "FAIL T_M9_HTTPS ($TRUST_LABEL): missing m9-https-ca-status response" >&2; exit 1; }

perms="$(adb_run shell run-as "$PKG" stat -c %a files/https-ca/ca.key files/https-ca/ca.crt 2>/dev/null | tr -d '\r' | tr '\n' ' ' | xargs || true)"
if [ "$perms" != "600 600" ]; then
    echo "FAIL T_M9_HTTPS ($TRUST_LABEL): expected ca.key/ca.crt perms '600 600', got '${perms}'" >&2
    exit 1
fi

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd m9-https-mitm-self-test >/dev/null
mitm_res="$(await_ctrl m9-https-mitm-self-test || true)"
[ -n "$mitm_res" ] || { echo "FAIL T_M9_HTTPS ($TRUST_LABEL): missing m9-https-mitm-self-test response" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ca_res" "$mitm_res" "$TRUST_LABEL" <<'PY'
import json, re, sys
ca, mitm, trust = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
errs = []
if not ca.get("ok"): errs.append("ca.ok!=true")
if not ca.get("exists"): errs.append("ca.exists!=true")
fp = str(ca.get("fingerprint_sha256", ""))
if not re.fullmatch(r"[0-9a-f]{64}", fp): errs.append(f"bad_fp={fp!r}")
if not ca.get("banking_app_bypass"): errs.append("banking_app_bypass!=true")
if not ca.get("banking_domain_bypass"): errs.append("banking_domain_bypass!=true")
if not ca.get("opt_in_intercept"): errs.append("opt_in_intercept!=true")
for k in ("ok", "ca_generated_0600", "blocked_url_403", "cosmetic_injected", "banking_spliced_bypass", "bad_upstream_rejected"):
    if not mitm.get(k): errs.append(f"mitm.{k}!=true")
if errs:
    print(f"FAIL T_M9_HTTPS ({trust}): {', '.join(errs)} | ca={ca} mitm={mitm}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T_M9_HTTPS ({trust}): ca_0600=true fp={fp[:16]} blocked_403=true cosmetic=true bank_splice=true bad_cert_fail_closed=true")
PY
