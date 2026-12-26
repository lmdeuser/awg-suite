#!/usr/bin/env bash
# T2: explain live-resolved RU domains/IPs -> direct/ru_bypass_v4, and non-RU control -> vpn (SPEC 16).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ADB_LOCK="${ADB_LOCK:-$ROOT/tests/adb/lock.sh}"
adb_run() { "$ADB_LOCK" adb "$@"; }

TRUST_LABEL="${1:-trusted}"
PKG="dev.awg.suite"
RU_CANDIDATES="${T2_RU_DOMAINS:-gosuslugi.ru ya.ru vk.com ozon.ru nalog.gov.ru}"
NON_RU_CONTROL="${T2_NON_RU_DOMAIN:-example.com}"

attached="$(adb_run devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
[ -n "$attached" ] || { echo "SKIP T2: no device attached"; exit 2; }

cleanup() {
    set +e
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

await_ctrl() {
    local want="$1" line="" i
    for i in $(seq 1 20); do
        line="$(adb_run logcat -d -s AWGCTRL:I | tr -d '\r' | grep "\"cmd\":\"${want}\"" | tail -n1 || true)"
        [ -n "$line" ] && { printf '%s\n' "${line#*AWGCTRL*: }"; return 0; }
        sleep 0.2
    done
    return 1
}

resolve_on_device() {
    local host="$1" out ip
    out="$(adb_run shell ping -c 1 -W 3 "$host" 2>&1 | tr -d '\r' || true)"
    ip="$(printf '%s\n' "$out" | sed -n 's/^PING [^ (]* (\([0-9][0-9.]*\)).*/\1/p' | head -n1)"
    printf '%s' "$ip"
}

# Resolve multiple independent RU domains live on the device (never hardcoded IPs, never a single domain).
resolved_pairs=()
for dom in $RU_CANDIDATES; do
    ip="$(resolve_on_device "$dom")"
    if [ -n "$ip" ]; then
        resolved_pairs+=("${dom}=${ip}")
    fi
done
if [ "${#resolved_pairs[@]}" -lt 2 ]; then
    echo "FAIL T2 ($TRUST_LABEL): resolved fewer than 2 RU domains on device (${resolved_pairs[*]:-none})" >&2
    exit 1
fi

ctrl_ip="$(resolve_on_device "$NON_RU_CONTROL")"
if [ -z "$ctrl_ip" ]; then
    echo "FAIL T2 ($TRUST_LABEL): failed to resolve non-RU control domain $NON_RU_CONTROL on device" >&2
    exit 1
fi

adb_run shell appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd tunnel-start \
    --ez compact_cache false --ez disable_ipv6 true --es split_mode ru-bypass >/dev/null

for _ in $(seq 1 20); do
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" --es cmd netstack-stats >/dev/null
    st="$(await_ctrl netstack-stats || true)"
    if printf '%s\n' "$st" | grep -q '"active":true'; then break; fi
    sleep 0.3
done

results_tsv=""
for pair in "${resolved_pairs[@]}"; do
    dom="${pair%%=*}"
    ip="${pair#*=}"
    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
        --es cmd explain --es target "$ip" --ei port 443 --ei proto 6 >/dev/null
    ip_line="$(await_ctrl explain || true)"
    [ -n "$ip_line" ] || { echo "FAIL T2 ($TRUST_LABEL): missing explain IP response for $dom ($ip)" >&2; exit 1; }

    adb_run logcat -c >/dev/null 2>&1 || true
    adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
        --es cmd explain --es target "$dom" --ei port 443 --ei proto 6 >/dev/null
    dom_line="$(await_ctrl explain || true)"
    [ -n "$dom_line" ] || { echo "FAIL T2 ($TRUST_LABEL): missing explain domain response for $dom" >&2; exit 1; }
    results_tsv+="${dom}"$'\t'"${ip}"$'\t'"${ip_line}"$'\t'"${dom_line}"$'\n'
done

adb_run logcat -c >/dev/null 2>&1 || true
adb_run shell am broadcast -n "$PKG/.ctrl.AwgCtrlReceiver" -a "$PKG.ctrl" \
    --es cmd explain --es target "$ctrl_ip" --ei port 443 --ei proto 6 >/dev/null
ctrl_line="$(await_ctrl explain || true)"
[ -n "$ctrl_line" ] || { echo "FAIL T2 ($TRUST_LABEL): missing explain response for control $NON_RU_CONTROL ($ctrl_ip)" >&2; exit 1; }

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$results_tsv" "$NON_RU_CONTROL" "$ctrl_ip" "$ctrl_line" "$TRUST_LABEL" <<'PY'
import json, sys

rows = [ln.split("\t") for ln in sys.argv[1].splitlines() if ln.strip()]
ctrl_dom, ctrl_ip, ctrl_exp, trust = sys.argv[2], sys.argv[3], json.loads(sys.argv[4]), sys.argv[5]
errs = []
ru_ip_hits = []
seen_ips = set()

for dom, ip, ip_raw, dom_raw in rows:
    ip_exp = json.loads(ip_raw)
    dom_exp = json.loads(dom_raw)
    seen_ips.add(ip)
    if ip_exp.get("ok") is not True:
        errs.append(f"{dom}({ip}): ip explain not ok")
    elif ip_exp.get("direction") == "direct" and ip_exp.get("rule") == "ru_bypass_v4":
        ru_ip_hits.append(f"{dom}({ip})")
    else:
        errs.append(f"{dom}({ip})={ip_exp.get('direction')}/{ip_exp.get('rule')}")
    if dom_exp.get("ok") is not True:
        errs.append(f"{dom}: domain explain not ok")
    elif dom.endswith(".ru") and (dom_exp.get("direction") != "direct" or dom_exp.get("rule") not in ("ru_tld_domains_v4", "direct_domains_v4")):
        errs.append(f"{dom}={dom_exp.get('direction')}/{dom_exp.get('rule')}")

if len(seen_ips) < 2:
    errs.append(f"distinct_ru_ips={len(seen_ips)}<2")
if ctrl_exp.get("ok") is not True or ctrl_exp.get("direction") != "vpn" or ctrl_exp.get("rule") == "ru_bypass_v4":
    errs.append(f"control {ctrl_dom}({ctrl_ip})={ctrl_exp.get('direction')}/{ctrl_exp.get('rule')}!=vpn")

if errs:
    print(f"FAIL T2 ({trust}): {'; '.join(errs)}", file=sys.stderr)
    sys.exit(1)
print(f"PASS T2 ({trust}): RU direct/ru_bypass_v4={','.join(ru_ip_hits)}; control {ctrl_dom}({ctrl_ip})={ctrl_exp['direction']}/{ctrl_exp['rule']}")
PY
