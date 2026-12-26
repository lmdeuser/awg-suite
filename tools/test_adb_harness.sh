#!/usr/bin/env bash
# Offline mock-adb test suite for tests/adb/provision.sh, trust_lib.sh, and run.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d /var/tmp/awg-suite-adb-test.XXXXXX)"
trap 'rm -rf -- "$TMP"' EXIT INT TERM
export TMPDIR="$TMP"

MOCK_BIN="$TMP/bin"
MOCK_LOG="$TMP/adb.log"
MOCK_STATE="$TMP/mock_device.env"
LOCK_LOG="$TMP/lock.log"
RU_TITLE=$'\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430'
RU_SUBMIT=$'\u041f\u0440\u043e\u0434\u043e\u043b\u0436\u0438\u0442\u044c'
export RU_TITLE RU_SUBMIT
mkdir -p "$MOCK_BIN"

cat > "$MOCK_BIN/adb" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "ADB:$*" >> "$MOCK_ADB_LOG"
# shellcheck source=/dev/null
source "$MOCK_ADB_STATE"
save() {
  cat > "$MOCK_ADB_STATE" <<S
DEV_ATTACHED="$DEV_ATTACHED"
WIFI_ON="$WIFI_ON"
ALWAYS_ON_APP="$ALWAYS_ON_APP"
ALWAYS_ON_LOCK="$ALWAYS_ON_LOCK"
PRIV_DNS_MODE="$PRIV_DNS_MODE"
PRIV_DNS_SPEC="$PRIV_DNS_SPEC"
WIFI_SCAN="$WIFI_SCAN"
BLE_SCAN="$BLE_SCAN"
ACTIVATE_VPN="$ACTIVATE_VPN"
ACTIVE_NET="$ACTIVE_NET"
WIFI_FLIP_AFTER="$WIFI_FLIP_AFTER"
WIFI_POLLS="$WIFI_POLLS"
RESOLVER_ACTIVE="$RESOLVER_ACTIVE"
TUNNEL_ACTIVE="$TUNNEL_ACTIVE"
NET_HANDLE="$NET_HANDLE"
PATH_CHANGES="$PATH_CHANGES"
FLUSH_COUNT="$FLUSH_COUNT"
BLOCKED_PKTS="$BLOCKED_PKTS"
LAST_CMD="$LAST_CMD"
LAST_QNAME="$LAST_QNAME"
LAST_QTYPE="$LAST_QTYPE"
LAST_HOST_PORT="$LAST_HOST_PORT"
LAST_TARGET="$LAST_TARGET"
LAST_URL="$LAST_URL"
LAST_EXP_SHA="$LAST_EXP_SHA"
LAST_AUTO_HOME="$LAST_AUTO_HOME"
LAST_APPLY_STANDBY="$LAST_APPLY_STANDBY"
HORIZON_PIN_STATE="$HORIZON_PIN_STATE"
TETHER_MODE="$TETHER_MODE"
TETHER_KS="$TETHER_KS"
SUB_COUNTRY="$SUB_COUNTRY"
SUB_MODE="$SUB_MODE"
SUB_TZ="$SUB_TZ"
SUB_LOCALE="$SUB_LOCALE"
SUB_SWITCH_OK="$SUB_SWITCH_OK"
CONSISTENCY_OK="$CONSISTENCY_OK"
GEO_ACTIVE="$GEO_ACTIVE"
GEO_PLACE_ID="$GEO_PLACE_ID"
GEO_OP="$GEO_OP"
PAUSED="$PAUSED"
PAUSE_TTL="$PAUSE_TTL"
FW_BLOCK_UID="$FW_BLOCK_UID"
LAST_UID="$LAST_UID"
LAST_PORT="$LAST_PORT"
ACCEL_ROT="$ACCEL_ROT"
USER_ROT="$USER_ROT"
S
}
case "${1:-}" in
  devices)
    echo "List of devices attached"
    [ "$DEV_ATTACHED" = "1" ] && echo "MOCKSERIAL001 device usb:1-1 model:MockPlay"
    if [ "$LAST_CMD" = "netstack-stats" ]; then
      echo "12-15 03:00:00.005 1000 1000 I AWGCTRL : {\"cmd\":\"netstack-stats\",\"active\":$([ "$TUNNEL_ACTIVE" = "1" ] && echo true || echo false),\"mtu\":1280,\"mss_clamp\":1240,\"net_handle\":$NET_HANDLE,\"protected_fds\":2,\"setsocknetwork_skipped\":false,\"path_changes\":$PATH_CHANGES,\"blocked_packets\":$BLOCKED_PKTS,\"resolver_flush_count\":$FLUSH_COUNT}"
    fi
    exit 0 ;;
  get-serialno)
    [ "$DEV_ATTACHED" = "1" ] || exit 1
    echo "MOCKSERIAL001"; exit 0 ;;
  install|reverse) exit 0 ;;
  logcat)
    [ "${2:-}" = "-c" ] && exit 0
    echo "12-15 03:00:00.000 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"status\",\"tunnel_active\":$([ "$RESOLVER_ACTIVE" = "1" ] || [ "$TUNNEL_ACTIVE" = "1" ] && echo true || echo false),\"vpn_path_state\":\"down\",\"tether\":\"$TETHER_MODE\"}"
    echo '12-15 03:00:00.001 1000 1000 I AWGPROBE: {"ok":true,"trust":"trusted","fgs_special_use_ok":true,"vpn_prepare_null":true,"exclude_route_ok":true,"vpn_establish_ok":true,"owner_uid_vpn":10123,"owner_uid_tun":10123,"owner_uid_self":10123,"owner_uid_err":"","location_extras_ok":true,"provider_properties_ok":true,"mock_location_ok":true,"strongbox_unavailable":true,"tee_fallback_ok":true,"cipher_roundtrip_ok":true,"ipc_roundtrip_ok":true,"tile_service_ok":true,"active_net_handle":1167,"setsocknetwork_rc":0}'
    if [ "$LAST_CMD" = "dns-probe" ]; then
      if [ "${MOCK_TRUSTED_DOT_BLOCKED:-0}" = "1" ] && { [ "$LAST_QNAME" = "dnssec-failed.org" ] || [ "$LAST_QNAME" = "cloudflare.com" ]; } && { [ "$ACTIVE_NET" = "WIFI" ] || [ "${MOCK_FORCE_DOT_BLOCKED:-0}" = "1" ]; }; then
        echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":false,"rcode":2,"ancount":0,"pinning":"system","dnssec":"enforcing","protected_fds":3,"setsocknetwork_skipped":false}'
      else
        case "$LAST_QNAME" in
          dnssec-failed.org) echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":true,"rcode":2,"ancount":0,"pinning":"system","dnssec":"enforcing","protected_fds":1,"setsocknetwork_skipped":false}' ;;
          probe.lan) echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":true,"rcode":3,"ancount":0,"pinning":"system","dnssec":"enforcing","protected_fds":0,"setsocknetwork_skipped":true}' ;;
          use-application-dns.net.) echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":true,"rcode":3,"ancount":0,"pinning":"system","dnssec":"enforcing","protected_fds":0,"setsocknetwork_skipped":true}' ;;
          google.com) echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":true,"rcode":0,"ancount":0,"pinning":"system","dnssec":"enforcing","protected_fds":0,"setsocknetwork_skipped":true}' ;;
          wrongsan*) echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":true,"rcode":2,"ancount":0,"pinning":"pinned","dnssec":"disabled","protected_fds":1,"setsocknetwork_skipped":true}' ;;
          *dot-stub.example.com) echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":true,"rcode":0,"ancount":1,"pinning":"pinned","dnssec":"disabled","protected_fds":1,"setsocknetwork_skipped":true}' ;;
          *) echo '12-15 03:00:00.002 1000 1000 I AWGCTRL : {"cmd":"dns-probe","ok":true,"rcode":0,"ancount":1,"pinning":"system","dnssec":"enforcing","protected_fds":1,"setsocknetwork_skipped":false}' ;;
        esac
      fi
    fi
    if [ "$LAST_CMD" = "awg-send-payload" ]; then
      if [ "$RESOLVER_ACTIVE" = "1" ]; then
        echo '12-15 03:00:00.003 1000 1000 I AWGCTRL : {"cmd":"awg-send-payload","ok":true,"protected_fds":1,"error":""}'
      else
        echo '12-15 03:00:00.003 1000 1000 I AWGCTRL : {"cmd":"awg-send-payload","ok":false,"protected_fds":0,"error":"protect_and_bind failed"}'
      fi
    fi
    if [ "$LAST_CMD" = "gateway-self-test" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"ok":true,"cmd":"gateway-self-test","secrets":4}'
    fi
    if [ "$LAST_CMD" = "gateway-transport-self-test" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"ok":true,"cmd":"gateway-transport-self-test","code":6,"abi_roundtrip":true,"state_roundtrip":true,"protected_fds":1,"setsocknetwork_skipped":false}'
    fi
    if [ "$LAST_CMD" = "m8-transport-self-test" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"cmd":"m8-transport-self-test","codec_ok":true,"ok":true,"vless_reality":true,"shadowsocks_aead":true,"trojan_tls":true,"protected_fds":4}'
    fi
    if [ "$LAST_CMD" = "m8-double-vpn-self-test" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"cmd":"m8-double-vpn-self-test","plan_ok":true,"ok":true,"hop1_mtu":1280,"inner_mtu":1200,"inner_mss":1160,"chained_packets":1,"protected_fds":2,"dual_keys_distinct":true}'
    fi
    if [ "$LAST_CMD" = "m9-https-ca-status" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"cmd":"m9-https-ca-status","ok":true,"exists":true,"fingerprint_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","banking_app_bypass":true,"banking_domain_bypass":true,"opt_in_intercept":true}'
    fi
    if [ "$LAST_CMD" = "m9-https-mitm-self-test" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"cmd":"m9-https-mitm-self-test","ok":true,"ca_generated_0600":true,"blocked_url_403":true,"cosmetic_injected":true,"banking_spliced_bypass":true,"bad_upstream_rejected":true,"error":""}'
    fi
    if [ "$LAST_CMD" = "subscription-self-test" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"ok":true,"cmd":"subscription-self-test","tests":5,"x25519":true}'
    fi
    if [ "$LAST_CMD" = "sub-refresh" ]; then
      echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"ok":true,"cmd":"sub-refresh","countries":52,"active_devices":3,"max_devices":7,"key_expires_at":"2027-01-01T00:00:00Z"}'
    fi
    if [ "$LAST_CMD" = "sub-switch" ]; then
      echo "12-15 03:00:00.004 1000 1000 I AWGCTRL : {\"ok\":$([ "$SUB_SWITCH_OK" = "1" ] && echo true || echo false),\"cmd\":\"sub-switch\",\"country\":\"$SUB_COUNTRY\",\"geo_place_id\":\"$GEO_PLACE_ID\",\"geo_applied\":$([ "$GEO_ACTIVE" = "1" ] && echo true || echo false),\"consistency_mode\":\"$SUB_MODE\",\"consistency_ok\":$([ "$CONSISTENCY_OK" = "1" ] && echo true || echo false)}"
    fi
    if [ "$LAST_CMD" = "sub-status" ]; then
      echo "12-15 03:00:00.004 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"sub-status\",\"country\":\"$SUB_COUNTRY\",\"geo_place_id\":\"$GEO_PLACE_ID\",\"geo_active\":$([ "$GEO_ACTIVE" = "1" ] && echo true || echo false)}"
    fi
    if [ "$LAST_CMD" = "sub-revoke" ]; then
      echo "12-15 03:00:00.004 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"sub-revoke\",\"country\":\"$SUB_COUNTRY\",\"revoked\":true,\"geo_active\":false}"
    fi
    if [ "$LAST_CMD" = "awg-watchdog-test" ]; then
      if [ "$RESOLVER_ACTIVE" = "1" ]; then
        echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"cmd":"awg-watchdog-test","ok":true,"doze_survived":true,"stale_teardown":true,"keepalive_restored":true,"protected_fds":2}'
      else
        echo '12-15 03:00:00.004 1000 1000 I AWGCTRL : {"cmd":"awg-watchdog-test","ok":false,"doze_survived":true,"stale_teardown":false,"keepalive_restored":false,"protected_fds":0}'
      fi
    fi
    if [ "$LAST_CMD" = "netstack-stats" ]; then
      echo "12-15 03:00:00.005 1000 1000 I AWGCTRL : {\"cmd\":\"netstack-stats\",\"active\":$([ "$TUNNEL_ACTIVE" = "1" ] && echo true || echo false),\"mtu\":1280,\"mss_clamp\":1240,\"net_handle\":$NET_HANDLE,\"protected_fds\":2,\"setsocknetwork_skipped\":false,\"path_changes\":$PATH_CHANGES,\"blocked_packets\":$BLOCKED_PKTS,\"resolver_flush_count\":$FLUSH_COUNT}"
    fi
    if [ "$LAST_CMD" = "explain" ]; then
      if [ -n "$FW_BLOCK_UID" ] && [ "$LAST_UID" = "$FW_BLOCK_UID" ]; then
        echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"explain\",\"target\":\"$LAST_TARGET\",\"direction\":\"block\",\"rule\":\"app_firewall_block\",\"tunnel_active\":true}"
      elif [ "$LAST_PORT" = "443" ] && { [ "$LAST_TARGET" = "1.1.1.1" ] || [ "$LAST_TARGET" = "8.8.8.8" ]; }; then
        echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"explain\",\"target\":\"$LAST_TARGET\",\"direction\":\"block\",\"rule\":\"client_doh_block\",\"tunnel_active\":false}"
      else
      case "$LAST_TARGET" in
        google.com) echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":true,"cmd":"explain","target":"google.com","direction":"vpn","rule":"vpn_domains_v4","tunnel_active":true}' ;;
        *.ru) echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"explain\",\"target\":\"$LAST_TARGET\",\"direction\":\"direct\",\"rule\":\"ru_tld_domains_v4\",\"tunnel_active\":true}" ;;
        203.0.113.*) echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"explain\",\"target\":\"$LAST_TARGET\",\"direction\":\"vpn\",\"rule\":\"default_mode_vpn\",\"tunnel_active\":true}" ;;
        198.51.100.*) echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"explain\",\"target\":\"$LAST_TARGET\",\"direction\":\"direct\",\"rule\":\"ru_bypass_v4\",\"tunnel_active\":true}" ;;
        *) echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"explain\",\"target\":\"$LAST_TARGET\",\"direction\":\"direct\",\"rule\":\"direct_domains_v4\",\"tunnel_active\":true}" ;;
      esac
      fi
    fi
    if [ "$LAST_CMD" = "pause" ]; then
      echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"cmd\":\"pause\",\"ok\":true,\"paused\":true,\"remaining_sec\":${PAUSE_TTL:-120},\"standby_direct\":true,\"tunnel_active\":false}"
    fi
    if [ "$LAST_CMD" = "resume" ]; then
      echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"resume","ok":true,"paused":false,"standby_direct":false,"tunnel_active":true}'
    fi
    if [ "$LAST_CMD" = "firewall-set" ]; then
      echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"firewall-set","ok":true,"rules":1,"applied":1,"transport":"wifi"}'
    fi
    if [ "$LAST_CMD" = "geo" ]; then
      case "$GEO_OP" in
        set)
          if [ "$SUB_MODE" = "enforce" ] && { [ "$SUB_TZ" = "9.0" ] || [ "$SUB_LOCALE" = "ja-JP" ]; }; then
            echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":false,"cmd":"geo","geo_active":false,"consistency_ok":false,"reason":"timezone_solar_delta"}'
          else
            echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"ok\":true,\"cmd\":\"geo\",\"geo_active\":true,\"geo_country\":\"${SUB_COUNTRY:-NL}\",\"lat\":52.3676,\"lon\":4.9041,\"consistency_ok\":true,\"reason\":\"ok\"}"
          fi ;;
        stop) echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":true,"cmd":"geo","geo_active":false,"reason":"stopped"}' ;;
        favorite-add) echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":true,"cmd":"geo","op":"favorite-add","count":1}' ;;
        favorite-del) echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":true,"cmd":"geo","op":"favorite-del","count":0}' ;;
        route-start) echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":true,"cmd":"geo","op":"route-start","route_active":true,"points":2}' ;;
        *) echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":true,"cmd":"geo","geo_active":false}' ;;
      esac
    fi
    if [ "$LAST_CMD" = "audit" ]; then
      echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"ok":true,"cmd":"audit","healthy":true,"checks":{"ru_intervals":7437},"warnings":[],"errors":[]}'
    fi
    if [ "$LAST_CMD" = "ru-refresh" ]; then
      if [ -n "$LAST_URL" ]; then
        echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"ru-refresh","ok":false,"error":"url_rejected"}'
      else
        echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"ru-refresh","ok":true,"base_count":7437,"merged_count":7437,"vpn_override_count":0,"old_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","new_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","error":""}'
      fi
    fi
    if [ "$LAST_CMD" = "ru-rollback" ]; then
      if [ "$LAST_EXP_SHA" = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ]; then
        echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"ru-rollback","ok":true,"previous_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","restored_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","error":""}'
      else
        echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"ru-rollback","ok":false,"error":"RU table changed concurrently; rollback refused"}'
      fi
    fi
    if [ "$LAST_CMD" = "adblock-probe" ]; then
      echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"adblock-probe","ok":true,"verdict":"always_null","blocked":{"name":"doubleclick.net","ok":true,"rcode":0,"addresses":["0.0.0.0"],"error":""},"control":{"name":"example.com","ok":true,"rcode":0,"addresses":["8.6.112.8"],"error":""},"error":""}'
    fi
    if [ "$LAST_CMD" = "tether-mode" ] || [ "$LAST_CMD" = "tether-status" ]; then
      lock_b=$([ "$ALWAYS_ON_LOCK" = "1" ] && [ "$ALWAYS_ON_APP" = "dev.awg.suite" ] && echo true || echo false)
      ks_b=$([ "$TETHER_KS" = "true" ] && echo true || echo false)
      keep_b=$([ "$ks_b" = "true" ] && echo false || echo true)
      if [ "$TETHER_MODE" = "dns" ]; then
        echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"cmd\":\"$LAST_CMD\",\"ok\":true,\"mode\":\"dns\",\"status\":\"offload-risk\",\"clients_filtered_dns\":true,\"clients_routed_vpn\":false,\"clients_direct_data\":true,\"clients_keep_internet_under_lockdown\":$keep_b,\"lockdown_enabled\":$lock_b,\"kill_switch\":$ks_b,\"bpf_offload_enabled\":true,\"root_available\":false,\"active_ifaces\":[\"ap0\"]}"
      elif [ "$TETHER_MODE" = "full" ]; then
        echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"cmd\":\"$LAST_CMD\",\"ok\":true,\"mode\":\"full\",\"status\":\"na\",\"clients_filtered_dns\":false,\"clients_routed_vpn\":false,\"clients_direct_data\":true,\"clients_keep_internet_under_lockdown\":$keep_b,\"lockdown_enabled\":$lock_b,\"kill_switch\":$ks_b,\"bpf_offload_enabled\":true,\"root_available\":false,\"active_ifaces\":[\"ap0\"]}"
      else
        echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"cmd\":\"$LAST_CMD\",\"ok\":true,\"mode\":\"off\",\"status\":\"off\",\"clients_filtered_dns\":false,\"clients_routed_vpn\":false,\"clients_direct_data\":true,\"clients_keep_internet_under_lockdown\":$keep_b,\"lockdown_enabled\":$lock_b,\"kill_switch\":$ks_b,\"bpf_offload_enabled\":true,\"root_available\":false,\"active_ifaces\":[\"ap0\"]}"
      fi
    fi
    if [ "$LAST_CMD" = "horizon-probe" ]; then
      if [ "$HORIZON_PIN_STATE" = "good" ]; then
        stby=$([ "$LAST_AUTO_HOME" = "true" ] && echo true || echo false)
        sdir=$([ "$stby" = "true" ] && [ "$LAST_APPLY_STANDBY" = "true" ] && echo true || echo false)
        echo "12-15 03:00:00.006 1000 1000 I AWGCTRL : {\"cmd\":\"horizon-probe\",\"trusted\":true,\"standby_home_gateway\":$stby,\"matched_horizon\":\"t11-home\",\"local_zone\":\"lan\",\"sealed_zones\":[],\"tunnel_active\":false,\"standby_direct\":$sdir}"
      else
        echo '12-15 03:00:00.006 1000 1000 I AWGCTRL : {"cmd":"horizon-probe","trusted":false,"standby_home_gateway":false,"sealed_zones":["lan"],"tunnel_active":false,"standby_direct":false}'
      fi
    fi
    exit 0 ;;
  exec-out)
    printf '\x89PNG\r\n\x1a\nMOCK\n'
    exit 0 ;;
  pull)
    [ -n "${3:-}" ] && printf '\x89PNG\r\n\x1a\nMOCK\n' > "$3"
    exit 0 ;;
  shell) shift ;;
  *) exit 0 ;;
esac
case "${1:-}" in
  pm)
    if [ "${2:-}" = "list" ]; then
      echo "package:dev.awg.suite uid:10466"
    fi
    exit 0 ;;
  ip*)
    echo "12: tun0: <POINTOPOINT,UP,LOWER_UP> mtu 1280"
    echo "    inet6 fd00::1/128 scope global"
    echo "    inet6 fe80::1/64 scope link"
    exit 0 ;;
  *nc*8.8.8.8*53*)
    BLOCKED_PKTS=$((BLOCKED_PKTS + 1))
    save
    exit 0 ;;
  ping)
    host="${*: -1}"
    case "$host" in
      gosuslugi.ru) echo "PING gosuslugi.ru (198.51.100.11) 56(84) bytes of data." ;;
      ya.ru) echo "PING ya.ru (198.51.100.12) 56(84) bytes of data." ;;
      vk.com) echo "PING vk.com (198.51.100.13) 56(84) bytes of data." ;;
      ozon.ru) echo "PING ozon.ru (198.51.100.14) 56(84) bytes of data." ;;
      nalog.gov.ru) echo "PING nalog.gov.ru (198.51.100.15) 56(84) bytes of data." ;;
      example.com) echo "PING example.com (203.0.113.10) 56(84) bytes of data." ;;
      *) echo "PING $host ($host) 56(84) bytes of data." ;;
    esac
    exit 0 ;;
  screencap)
    exit 0 ;;
  uiautomator|cat)
    case "${2:-}" in
      *awg-t35-home.xml*)
        printf '<node text="AWG Suite"/><node text="%s"/><node text="01:24:36"/><node text="%s"/><node text="%s"/><node text="34 %s"/><node text="84 %s"/><node text="12 %s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/>\n' \
          $'\u041f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u043e' $'\u041d\u0438\u0434\u0435\u0440\u043b\u0430\u043d\u0434\u044b' $'\u0410\u043c\u0441\u0442\u0435\u0440\u0434\u0430\u043c' \
          $'\u043c\u0441' $'\u041c\u0431\u0438\u0442/\u0441' $'\u041c\u0431\u0438\u0442/\u0441' \
          $'\u0413\u043b\u0430\u0432\u043d\u0430\u044f' $'\u0421\u0435\u0440\u0432\u0435\u0440\u044b' $'\u041c\u0430\u0440\u0448\u0440\u0443\u0442\u044b' $'\u0417\u0430\u0449\u0438\u0442\u0430' $'\u041d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438' ;;
      *awg-t35-servers.xml*)
        printf '<node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="%s"/><node text="124 %s"/>\n' \
          $'\u0421\u0435\u0440\u0432\u0435\u0440\u044b' $'\u041f\u043e\u0438\u0441\u043a \u0441\u0442\u0440\u0430\u043d\u044b' $'\u0412\u0441\u0435' $'\u0418\u0437\u0431\u0440\u0430\u043d\u043d\u043e\u0435' $'\u041c\u043e\u0438' \
          $'\u041d\u0438\u0434\u0435\u0440\u043b\u0430\u043d\u0434\u044b' $'\u0413\u0435\u0440\u043c\u0430\u043d\u0438\u044f' $'\u0424\u0438\u043d\u043b\u044f\u043d\u0434\u0438\u044f' $'\u0421\u0428\u0410' $'\u043c\u0441' ;;
      *) echo "<node text=\"$RU_TITLE\"/><node text=\"$RU_SUBMIT\"/>" ;;
    esac
    exit 0 ;;
  run-as*)
    if [ "${1:-}" != "run-as" ]; then
      case "$1" in
        *horizons.d/t11.conf*)
          body="$(cat)"
          if printf '%s' "$body" | grep -q 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'; then
            HORIZON_PIN_STATE="bad"
          else
            HORIZON_PIN_STATE="good"
          fi
          save ;;
        *"rm -rf files/horizons.d"*) HORIZON_PIN_STATE="none"; save ;;
        *"test -d files/horizons.d"*) exit 1 ;;
        *"pwd"*) echo "/data/user/0/dev.awg.suite" ;;
        *"cat >"*) cat >/dev/null ;;
      esac
      exit 0
    fi
    shift 2
    case "${1:-}" in
      pwd) echo "/data/user/0/dev.awg.suite" ;;
      stat) printf '600\n600\n' ;;
      sh) ;;
      test) exit 1 ;;
    esac
    if [ "$LAST_CMD" = "netstack-stats" ]; then
      echo "12-15 03:00:00.005 1000 1000 I AWGCTRL : {\"cmd\":\"netstack-stats\",\"active\":$([ "$TUNNEL_ACTIVE" = "1" ] && echo true || echo false),\"mtu\":1280,\"mss_clamp\":1240,\"net_handle\":$NET_HANDLE,\"protected_fds\":2,\"setsocknetwork_skipped\":false,\"path_changes\":$PATH_CHANGES,\"blocked_packets\":$BLOCKED_PKTS,\"resolver_flush_count\":$FLUSH_COUNT}"
    fi
    exit 0 ;;
  am)
    shift
    if [ "${1:-}" = "broadcast" ]; then
      shift
      LAST_URL=""
      LAST_EXP_SHA=""
      LAST_AUTO_HOME="true"
      LAST_APPLY_STANDBY="false"
      LAST_UID="-1"
      LAST_PORT="443"
      GEO_OP=""
      FW_ACT=""
      while [ "$#" -gt 0 ]; do
        case "${1:-}" in
          --es)
            case "${2:-}" in
              cmd) LAST_CMD="${3:-}" ;;
              qname) LAST_QNAME="${3:-}" ;;
              host_port) LAST_HOST_PORT="${3:-}" ;;
              target) LAST_TARGET="${3:-}" ;;
              url) LAST_URL="${3:-}" ;;
              expected_sha256) LAST_EXP_SHA="${3:-}" ;;
              country) SUB_COUNTRY="${3:-}" ;;
              mode) SUB_MODE="${3:-}"; [ "$LAST_CMD" = "tether-mode" ] && TETHER_MODE="${3:-off}" ;;
              locale|locale_tag) SUB_LOCALE="${3:-}" ;;
              op) GEO_OP="${3:-}" ;;
              action) FW_ACT="${3:-}" ;;
            esac; shift 3 ;;
          --ef) [ "${2:-}" = "tz_offset" ] || [ "${2:-}" = "tz_offset_hours" ] && SUB_TZ="${3:-0.0}"; shift 3 ;;
          --ei)
            case "${2:-}" in
              qtype) LAST_QTYPE="${3:-1}" ;;
              uid) LAST_UID="${3:- -1}" ;;
              port) LAST_PORT="${3:-443}" ;;
              ttl) PAUSE_TTL="${3:-120}" ;;
            esac; shift 3 ;;
          --ez)
            case "${2:-}" in
              auto_home_horizon) LAST_AUTO_HOME="${3:-true}" ;;
              apply_standby) LAST_APPLY_STANDBY="${3:-false}" ;;
              kill_switch) TETHER_KS="${3:-false}" ;;
            esac; shift 3 ;;
          *) shift ;;
        esac
      done
      if [ "$LAST_CMD" = "profile-self-test" ]; then
        echo "Broadcast completed: result=${MOCK_T32_RESULT:-32}"
      fi
      if [ "$LAST_CMD" = "sub-switch" ]; then
        case "$SUB_COUNTRY" in
          NL) GEO_PLACE_ID="nl-ams"; GEO_ACTIVE="1"; SUB_SWITCH_OK="1"; CONSISTENCY_OK="1" ;;
          DE) GEO_PLACE_ID="de-fra"
              if [ "$SUB_MODE" = "enforce" ] && { [ "$SUB_TZ" = "9.0" ] || [ "$SUB_LOCALE" = "ja-JP" ]; }; then
                GEO_ACTIVE="0"; SUB_SWITCH_OK="0"; CONSISTENCY_OK="0"
              else
                GEO_ACTIVE="1"; SUB_SWITCH_OK="1"; CONSISTENCY_OK="1"
              fi ;;
        esac
      fi
      [ "$LAST_CMD" = "sub-revoke" ] && { GEO_ACTIVE="0"; SUB_COUNTRY=""; GEO_PLACE_ID=""; }
      [ "$LAST_CMD" = "geo" ] && [ "$GEO_OP" = "set" ] && {
        if [ "$SUB_MODE" = "enforce" ] && { [ "$SUB_TZ" = "9.0" ] || [ "$SUB_LOCALE" = "ja-JP" ]; }; then
          GEO_ACTIVE="0"
        else
          GEO_ACTIVE="1"
        fi
      }
      [ "$LAST_CMD" = "geo" ] && [ "$GEO_OP" = "stop" ] && GEO_ACTIVE="0"
      [ "$LAST_CMD" = "firewall-set" ] && { [ "$FW_ACT" = "block" ] && FW_BLOCK_UID="10466" || FW_BLOCK_UID=""; }
      [ "$LAST_CMD" = "pause" ] && { PAUSED="1"; TUNNEL_ACTIVE="0"; }
      [ "$LAST_CMD" = "resume" ] && { PAUSED="0"; TUNNEL_ACTIVE="1"; }
      [ "$LAST_CMD" = "resolver-start" ] && RESOLVER_ACTIVE="1"
      [ "$LAST_CMD" = "resolver-stop" ] && RESOLVER_ACTIVE="0"
      [ "$LAST_CMD" = "tunnel-start" ] && { TUNNEL_ACTIVE="1"; RESOLVER_ACTIVE="1"; }
      [ "$LAST_CMD" = "tunnel-stop" ] && { TUNNEL_ACTIVE="0"; RESOLVER_ACTIVE="0"; }
      save
    fi
    if [ "$LAST_CMD" = "netstack-stats" ]; then
      echo "12-15 03:00:00.005 1000 1000 I AWGCTRL : {\"cmd\":\"netstack-stats\",\"active\":$([ "$TUNNEL_ACTIVE" = "1" ] && echo true || echo false),\"mtu\":1280,\"mss_clamp\":1240,\"net_handle\":$NET_HANDLE,\"protected_fds\":2,\"setsocknetwork_skipped\":false,\"path_changes\":$PATH_CHANGES,\"blocked_packets\":$BLOCKED_PKTS,\"resolver_flush_count\":$FLUSH_COUNT}"
    fi
    exit 0 ;;
  dumpsys)
    if [ "${2:-}" = "meminfo" ]; then
      echo "  TOTAL PSS:   42184            TOTAL RSS:   91234      TOTAL SWAP PSS:        0"
      exit 0
    fi
    if [ "${2:-}" = "tethering" ]; then
      echo "Tethering:"
      echo "  Configuration:"
      echo "    enableBpfOffload: true"
      echo "  Tether state:"
      echo "    ap0 - TetheredState - lastError = 0"
      echo "    Current upstream interface(s): [wlan0]"
      exit 0
    fi
    if [ "${2:-}" = "package" ]; then
      echo "ServiceInfo: AwgTileService permission=android.permission.BIND_QUICK_SETTINGS_TILE"
      exit 0
    fi
    if [ "${2:-}" = "location" ]; then
      if [ "$GEO_ACTIVE" = "1" ]; then
        lat="52.367600"; lon="4.904100"
        [ "$SUB_COUNTRY" = "DE" ] && { lat="50.110900"; lon="8.682100"; }
        echo "  gps provider: last location=Location[gps $lat,$lon hAcc=12]"
        echo "  network provider: last location=Location[network $lat,$lon hAcc=12]"
        echo "  fused provider: last location=Location[fused $lat,$lon hAcc=12]"
      fi
      exit 0
    fi
    [ "${2:-}" = "connectivity" ] || exit 0
    if [ "$WIFI_ON" = "0" ] && [ "$ACTIVE_NET" = "WIFI" ]; then
      WIFI_POLLS=$((WIFI_POLLS + 1))
      if [ "$WIFI_FLIP_AFTER" -ge 0 ] && [ "$WIFI_POLLS" -ge "$WIFI_FLIP_AFTER" ]; then
        ACTIVE_NET="CELLULAR"; NET_HANDLE="12"
        [ "$TUNNEL_ACTIVE" = "1" ] && { PATH_CHANGES=$((PATH_CHANGES + 1)); FLUSH_COUNT=$((FLUSH_COUNT + 2)); }
      fi
      save
    elif [ "$WIFI_ON" = "1" ] && [ "$ACTIVE_NET" = "CELLULAR" ]; then
      ACTIVE_NET="WIFI"; NET_HANDLE="11"
      [ "$TUNNEL_ACTIVE" = "1" ] && { PATH_CHANGES=$((PATH_CHANGES + 1)); FLUSH_COUNT=$((FLUSH_COUNT + 2)); }
      save
    fi
    if [ "$ACTIVE_NET" = "WIFI" ]; then
      echo "Active default network: 271"
      echo "  NetworkAgentInfo{network{271}  handle{11}  ni{WIFI CONNECTED}  lp{{InterfaceName: wlan0}}  nc{[ Transports: WIFI Capabilities: VALIDATED ]}}"
      echo "  NetworkAgentInfo{network{268}  handle{12}  ni{MOBILE CONNECTED}  lp{{InterfaceName: ccmni4}}  nc{[ Transports: CELLULAR Capabilities: VALIDATED ]}}"
    else
      echo "Active default network: 268"
      echo "  NetworkAgentInfo{network{268}  handle{12}  ni{MOBILE CONNECTED}  lp{{InterfaceName: ccmni4}}  nc{[ Transports: CELLULAR Capabilities: VALIDATED ]}}"
    fi ;;
  appops)
    if [ "${2:-}" = "set" ] && [ "${6:-}" = "ACTIVATE_VPN" ]; then ACTIVATE_VPN="${7:-ignore}"; save
    elif [ "${2:-}" = "get" ] && [ "${6:-}" = "ACTIVATE_VPN" ]; then
      [ "$ACTIVATE_VPN" = "allow" ] && echo "ACTIVATE_VPN: allow" || echo "Default mode: ignore"
    fi ;;
  settings)
    op="${2:-}"; ns="${3:-}"; key="${4:-}"; val="${5:-}"
    if [ "$op" = "get" ]; then
      case "$ns/$key" in
        secure/always_on_vpn_app) echo "$ALWAYS_ON_APP" ;;
        secure/always_on_vpn_lockdown) echo "$ALWAYS_ON_LOCK" ;;
        global/private_dns_mode) echo "$PRIV_DNS_MODE" ;;
        global/private_dns_specifier) echo "$PRIV_DNS_SPEC" ;;
        global/wifi_scan_always_enabled) echo "$WIFI_SCAN" ;;
        global/ble_scan_always_enabled) echo "$BLE_SCAN" ;;
        global/wifi_on) echo "$WIFI_ON" ;;
        system/accelerometer_rotation) echo "$ACCEL_ROT" ;;
        system/user_rotation) echo "$USER_ROT" ;;
        *) echo "null" ;;
      esac
    elif [ "$op" = "put" ] || [ "$op" = "delete" ]; then
      [ "$op" = "delete" ] && val="null"
      case "$ns/$key" in
        secure/always_on_vpn_app) ALWAYS_ON_APP="$val" ;;
        secure/always_on_vpn_lockdown) ALWAYS_ON_LOCK="$val" ;;
        global/private_dns_mode) PRIV_DNS_MODE="$val" ;;
        global/private_dns_specifier) PRIV_DNS_SPEC="$val" ;;
        global/wifi_scan_always_enabled) WIFI_SCAN="$val" ;;
        global/ble_scan_always_enabled) BLE_SCAN="$val" ;;
        system/accelerometer_rotation) ACCEL_ROT="$val" ;;
        system/user_rotation) USER_ROT="$val" ;;
      esac
      save
    fi ;;
  cmd)
    if [ "${2:-}" = "wifi" ] && [ "${3:-}" = "status" ]; then
      [ "$WIFI_ON" = "1" ] && echo "Wifi is enabled" || echo "Wifi is disabled"
    elif [ "${2:-}" = "wifi" ] && [ "${3:-}" = "set-wifi-enabled" ]; then
      [ "${4:-}" = "disabled" ] && { WIFI_ON="0"; WIFI_POLLS="0"; } || WIFI_ON="1"
      save
    fi ;;
esac
EOF
chmod 0755 "$MOCK_BIN/adb"

printf '#!/usr/bin/env bash\nset -euo pipefail\necho "LOCK:$*" >> "$MOCK_LOCK_LOG"\nexec "$@"\n' > "$TMP/mock_lock.sh"
chmod 0755 "$TMP/mock_lock.sh"

reset_mock_device() {
    : > "$MOCK_LOG"; : > "$LOCK_LOG"
    cat > "$MOCK_STATE" <<'S'
DEV_ATTACHED="1"
WIFI_ON="1"
ALWAYS_ON_APP="null"
ALWAYS_ON_LOCK="0"
PRIV_DNS_MODE="off"
PRIV_DNS_SPEC="one.one.one.one"
WIFI_SCAN="0"
BLE_SCAN="0"
ACTIVATE_VPN="ignore"
ACTIVE_NET="WIFI"
WIFI_FLIP_AFTER="2"
WIFI_POLLS="0"
RESOLVER_ACTIVE="0"
TUNNEL_ACTIVE="0"
NET_HANDLE="11"
PATH_CHANGES="0"
FLUSH_COUNT="0"
BLOCKED_PKTS="0"
LAST_CMD=""
LAST_QNAME=""
LAST_QTYPE="1"
LAST_HOST_PORT=""
LAST_TARGET=""
LAST_URL=""
LAST_EXP_SHA=""
LAST_AUTO_HOME="true"
LAST_APPLY_STANDBY="false"
HORIZON_PIN_STATE="none"
TETHER_MODE="off"
TETHER_KS="false"
SUB_COUNTRY=""
SUB_MODE="warn"
SUB_TZ="0.0"
SUB_LOCALE=""
SUB_SWITCH_OK="0"
CONSISTENCY_OK="1"
GEO_ACTIVE="0"
GEO_PLACE_ID=""
GEO_OP=""
PAUSED="0"
PAUSE_TTL="120"
FW_BLOCK_UID=""
LAST_UID="-1"
LAST_PORT="443"
ACCEL_ROT="1"
USER_ROT="0"
S
}

export PATH="$MOCK_BIN:$PATH" MOCK_ADB_LOG="$MOCK_LOG" MOCK_ADB_STATE="$MOCK_STATE"
export MOCK_LOCK_LOG="$LOCK_LOG" ADB_LOCK="$TMP/mock_lock.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_grep() { grep -qE -- "$1" "$2" || fail "$3 (missing: $1)"; }
assert_not_grep() { ! grep -qE -- "$1" "$2" || fail "$3 (unexpected: $1)"; }

echo "[1/6] Test provision.sh steps, lock wrapper, and snapshot/restore"
reset_mock_device
FAKE_APK="$TMP/fake-asan.apk"; touch "$FAKE_APK"; STATE_ENV="$TMP/state.env"
[ -x "$ROOT/tests/adb/provision.sh" ] || fail "missing executable tests/adb/provision.sh"

"$ROOT/tests/adb/provision.sh" --apk "$FAKE_APK" --state-file "$STATE_ENV" > "$TMP/prov.out"
assert_grep "LOCK:adb install --no-incremental -r $FAKE_APK" "$LOCK_LOG" "expected locked, non-incremental install"
assert_grep "ADB:shell input keyevent KEYCODE_WAKEUP" "$MOCK_LOG" "missing WAKEUP"
assert_grep "ADB:shell pm grant dev.awg.suite android.permission.POST_NOTIFICATIONS" "$MOCK_LOG" "missing POST_NOTIFICATIONS"
assert_grep "ADB:shell pm grant dev.awg.suite android.permission.ACCESS_FINE_LOCATION" "$MOCK_LOG" "missing ACCESS_FINE_LOCATION"
assert_grep "ADB:shell appops set --user 0 dev.awg.suite android:mock_location allow" "$MOCK_LOG" "missing mock_location"
assert_grep "ADB:shell appops set --user 0 dev.awg.suite ACTIVATE_VPN allow" "$MOCK_LOG" "missing ACTIVATE_VPN allow"
assert_grep "ADB:shell appops get --user 0 dev.awg.suite ACTIVATE_VPN" "$MOCK_LOG" "missing ACTIVATE_VPN verify"
assert_grep "ADB:shell settings put global private_dns_mode off" "$MOCK_LOG" "missing private_dns_mode off"
assert_grep "ADB:shell settings put global captive_portal_mode 0" "$MOCK_LOG" "missing captive_portal_mode 0"
assert_grep "ADB:shell settings put global wifi_scan_always_enabled 0" "$MOCK_LOG" "missing wifi_scan 0"
assert_grep "ADB:shell settings put global ble_scan_always_enabled 0" "$MOCK_LOG" "missing ble_scan 0"
assert_grep "ADB:shell dumpsys deviceidle whitelist \+dev.awg.suite" "$MOCK_LOG" "missing deviceidle whitelist"
assert_grep "ADB:shell settings put secure always_on_vpn_app dev.awg.suite" "$MOCK_LOG" "missing always_on_vpn_app"
assert_grep "ADB:shell settings put secure always_on_vpn_lockdown 1" "$MOCK_LOG" "missing always_on_vpn_lockdown"
assert_not_grep "/data/local/tmp|org\.amnezia\.vpn|stayon" "$MOCK_LOG" "forbidden adb call"
[ "$(wc -l < "$MOCK_LOG")" -eq "$(wc -l < "$LOCK_LOG")" ] || fail "adb call bypassed lock.sh"

"$ROOT/tests/adb/provision.sh" --restore --state-file "$STATE_ENV" > "$TMP/restore.out"
assert_grep "ADB:shell settings delete secure always_on_vpn_app" "$MOCK_LOG" "null must use settings delete"
assert_grep "ADB:shell settings put secure always_on_vpn_lockdown 0" "$MOCK_LOG" "lockdown 0 not restored"
assert_grep "ADB:shell settings put global private_dns_mode off" "$MOCK_LOG" "private_dns_mode not restored"
assert_grep "ADB:shell settings put global private_dns_specifier one.one.one.one" "$MOCK_LOG" "private_dns_specifier not restored"
assert_grep "ADB:shell settings delete global captive_portal_mode" "$MOCK_LOG" "captive_portal_mode not restored"
# shellcheck source=/dev/null
source "$MOCK_STATE"
[ "$ALWAYS_ON_APP" = "null" ] && [ "$ALWAYS_ON_LOCK" = "0" ] || fail "state not restored"

echo "[2/6] Test provision.sh --no-install and --no-always-on"
reset_mock_device
"$ROOT/tests/adb/provision.sh" --no-install --no-always-on --state-file "$TMP/s2.env" > "$TMP/p2.out"
assert_not_grep "ADB:install" "$MOCK_LOG" "--no-install failed"
assert_not_grep "always_on_vpn_app dev.awg.suite" "$MOCK_LOG" "--no-always-on failed"

echo "[3/6] Test lock FD is not inherited by spawned children"
LOCK_CHILD_PID="$TMP/lock-child.pid"
export LOCK_CHILD_PID
"$ROOT/tests/adb/lock.sh" bash -c 'sleep 30 & echo "$!" > "$LOCK_CHILD_PID"'
lock_child="$(cat "$LOCK_CHILD_PID")"
set +e
timeout 1 "$ROOT/tests/adb/lock.sh" true
lock_rc=$?
set -e
kill "$lock_child" 2>/dev/null || true
[ "$lock_rc" -eq 0 ] || fail "spawned child retained the ADB flock"

echo "[4/6] Test trust_lib.sh switching, timeout, and restore"
[ -f "$ROOT/tests/adb/trust_lib.sh" ] || fail "missing tests/adb/trust_lib.sh"
reset_mock_device
export TRUST_MAX_POLLS=5 TRUST_POLL_INTERVAL_SEC=0
# shellcheck source=/dev/null
source "$ROOT/tests/adb/trust_lib.sh"
orig_w="$(trust_snapshot_wifi)"
[ "$orig_w" = "1" ] || fail "expected orig wifi=1, got $orig_w"
out_u="$(trust_enter untrusted)"
printf '%s\n' "$out_u" | grep -q "TRUST_CLASS=untrusted" || fail "missing TRUST_CLASS=untrusted"
printf '%s\n' "$out_u" | grep -q "ACTIVE_NETWORK=268 ccmni4 CELLULAR" || fail "missing CELLULAR summary: $out_u"
trust_restore_wifi "$orig_w" > /dev/null
out_t="$(trust_enter trusted)"
printf '%s\n' "$out_t" | grep -q "ACTIVE_NETWORK=271 wlan0 WIFI" || fail "missing WIFI summary: $out_t"
out_uw="$(trust_enter untrusted-wifi)"
printf '%s\n' "$out_uw" | grep -q "TRUST_CLASS=untrusted-wifi" || fail "missing TRUST_CLASS=untrusted-wifi"
sed -i 's/WIFI_FLIP_AFTER="2"/WIFI_FLIP_AFTER="-1"/' "$MOCK_STATE"
if trust_enter untrusted >/dev/null 2>&1; then fail "expected timeout failure when CELLULAR never activates"; fi

echo "[5/6] Test run.sh --trust both, logging, trap restore, and regression diff"
reset_mock_device
mkdir -p "$TMP/fake_root/tests/adb" "$TMP/fake_root/reports"
cp "$ROOT/tests/adb/"*.sh "$TMP/fake_root/tests/adb/"
mkdir -p "$TMP/fake_root/tests/host/awg"
cp "$ROOT/tests/host/awg/test_qr_decoder.cpp" "$TMP/fake_root/tests/host/awg/"
if MOCK_T32_RESULT=0 "$TMP/fake_root/tests/adb/t32.sh" >"$TMP/t32.out" 2>&1; then
    fail "T32 accepted an unhandled broadcast"
fi
assert_grep "FAIL T32: profile self-test" "$TMP/t32.out" "unexpected T32 failure"
printf '#!/usr/bin/env bash\necho "PASS T31: mock"\n' > "$TMP/fake_root/tests/adb/t31.sh"
chmod 0755 "$TMP/fake_root/tests/adb/t31.sh"
export T27_GOOD_COUNT=3 T28_NO_BUILD=1 T28_BASELINE_BYTES=2902668 T28_CURRENT_BYTES=5329996
"$TMP/fake_root/tests/adb/run.sh" --trust both --apk "$FAKE_APK" > "$TMP/run.out"
log_file="$(ls -1 "$TMP/fake_root/reports"/adb-*.log | tail -n1)"
assert_grep "TRUST_CLASS=trusted" "$log_file" "missing trusted run in log"
assert_grep "TRUST_CLASS=untrusted" "$log_file" "missing untrusted run in log"
assert_grep "PASS trusted:CTRL_STATUS" "$log_file" "missing trusted CTRL_STATUS"
assert_grep "PASS untrusted:CTRL_STATUS" "$log_file" "missing untrusted CTRL_STATUS"
assert_grep "PASS trusted:T1" "$log_file" "missing trusted T1"
assert_grep "PASS trusted:T2" "$log_file" "missing trusted T2"
assert_grep "PASS trusted:T3" "$log_file" "missing trusted T3"
assert_grep "PASS trusted:T4" "$log_file" "missing trusted T4"
assert_grep "PASS trusted:T5" "$log_file" "missing trusted T5"
assert_grep "PASS trusted:T6" "$log_file" "missing trusted T6"
assert_grep "PASS trusted:T7" "$log_file" "missing trusted T7"
assert_grep "PASS trusted:T8" "$log_file" "missing trusted T8"
assert_grep "PASS trusted:T9" "$log_file" "missing trusted T9"
assert_grep "PASS trusted:T10" "$log_file" "missing trusted T10"
assert_grep "PASS trusted:T11" "$log_file" "missing trusted T11"
assert_grep "PASS trusted:T12" "$log_file" "missing trusted T12"
assert_grep "PASS untrusted:T12" "$log_file" "missing untrusted T12"
assert_grep "PASS trusted:T13" "$log_file" "missing trusted T13"
assert_grep "PASS trusted:T14" "$log_file" "missing trusted T14"
assert_grep "PASS trusted:T15" "$log_file" "missing trusted T15"
assert_grep "PASS trusted:T16" "$log_file" "missing trusted T16"
assert_grep "PASS trusted:T17" "$log_file" "missing trusted T17"
assert_grep "PASS trusted:T18" "$log_file" "missing trusted T18"
assert_grep "PASS trusted:T26" "$log_file" "missing trusted T26"
assert_grep "PASS untrusted:T26" "$log_file" "missing untrusted T26"
assert_grep "PASS trusted:T27" "$log_file" "missing trusted T27"
assert_grep "PASS untrusted:T27" "$log_file" "missing untrusted T27"
assert_grep "PASS trusted:T_GATEWAY_BOOTSTRAP" "$log_file" "missing trusted Gateway bootstrap"
assert_grep "PASS untrusted:T_GATEWAY_BOOTSTRAP" "$log_file" "missing untrusted Gateway bootstrap"
assert_grep "PASS trusted:T34" "$log_file" "missing trusted T34"
assert_grep "PASS untrusted:T34" "$log_file" "missing untrusted T34"
assert_grep "PASS trusted:T_CAPTCHA_UI" "$log_file" "missing trusted Captcha UI"
assert_grep "PASS untrusted:T_CAPTCHA_UI" "$log_file" "missing untrusted Captcha UI"
assert_grep "PASS trusted:T35" "$log_file" "missing trusted T35"
assert_grep "PASS untrusted:T35" "$log_file" "missing untrusted T35"
assert_grep "ADB:shell am start -S -W -n dev\.awg\.suite/\.MainActivity" "$MOCK_LOG" "missing clean am start -S in T35"
assert_grep "ADB:shell screencap -p /data/local/tmp/awg-t35-shot\.png" "$MOCK_LOG" "missing device screencap in T35"
assert_grep "ADB:pull /data/local/tmp/awg-t35-shot\.png" "$MOCK_LOG" "missing screencap pull in T35"
[ -s "$TMP/fake_root/reports/screen-m2b-004-panel1-home.png" ] || fail "missing T35 panel 1 screenshot"
[ -s "$TMP/fake_root/reports/screen-m2b-004-panel2-servers.png" ] || fail "missing T35 panel 2 screenshot"
assert_grep "PASS trusted:T32" "$log_file" "missing trusted T32"
assert_grep "PASS untrusted:T32" "$log_file" "missing untrusted T32"
assert_grep "PASS trusted:T33" "$log_file" "missing trusted T33"
assert_grep "PASS untrusted:T33" "$log_file" "missing untrusted T33"
assert_grep "PASS trusted:T36" "$log_file" "missing trusted T36"
assert_grep "PASS untrusted:T36" "$log_file" "missing untrusted T36"
assert_grep "PASS trusted:T_M8_TRANSPORTS" "$log_file" "missing trusted T_M8_TRANSPORTS"
assert_grep "PASS untrusted:T_M8_TRANSPORTS" "$log_file" "missing untrusted T_M8_TRANSPORTS"
assert_grep "PASS trusted:T_M8_DOUBLE_VPN" "$log_file" "missing trusted T_M8_DOUBLE_VPN"
assert_grep "PASS untrusted:T_M8_DOUBLE_VPN" "$log_file" "missing untrusted T_M8_DOUBLE_VPN"
assert_grep "PASS trusted:T_M9_HTTPS" "$log_file" "missing trusted T_M9_HTTPS"
assert_grep "PASS untrusted:T_M9_HTTPS" "$log_file" "missing untrusted T_M9_HTTPS"
assert_grep "PASS T24" "$log_file" "missing T24"
assert_grep "PASS T28" "$log_file" "missing T28"
assert_grep "ADB:shell am broadcast .*--es cmd resolver-start" "$MOCK_LOG" "missing resolver-start broadcast"
assert_grep "ADB:shell am broadcast .*--es cmd resolver-stop" "$MOCK_LOG" "missing resolver-stop broadcast"
assert_grep "ADB:shell am broadcast .*--es cmd awg-send-payload .*--es payload '<b 0x50494e47> <r 4>'" "$MOCK_LOG" "missing remote-quoted UDP send_payload"
assert_grep "ADB:shell am broadcast .*--es cmd awg-send-payload .*--es payload '<b 0xca01> <r 8>'" "$MOCK_LOG" "missing remote-quoted TCP send_payload"
assert_not_grep "ADB:shell am start-foreground-service" "$MOCK_LOG" "direct start-foreground-service must not be used"
# shellcheck source=/dev/null
source "$MOCK_STATE"
[ "$WIFI_ON" = "1" ] && [ "$ALWAYS_ON_APP" = "null" ] && [ "$ALWAYS_ON_LOCK" = "0" ] || fail "run.sh trap failed to restore device"

# Trusted WAN DoT blocked -> NA trusted:T26, PASS untrusted:T26, MATRIX_VERDICT=PASS; untrusted blocked -> FAIL
reset_mock_device
MOCK_TRUSTED_DOT_BLOCKED=1 "$TMP/fake_root/tests/adb/run.sh" --trust both --apk "$FAKE_APK" > "$TMP/run_na.out"
na_log="$(ls -1 "$TMP/fake_root/reports"/adb-*.log | tail -n1)"
assert_grep "NA trusted:T26" "$na_log" "missing NA trusted:T26 when WAN DoT blocked"
assert_grep "PASS untrusted:T26" "$na_log" "missing PASS untrusted:T26"
assert_grep "MATRIX_VERDICT=PASS" "$na_log" "matrix should pass when only trusted T26 is NA"
if MOCK_TRUSTED_DOT_BLOCKED=1 MOCK_FORCE_DOT_BLOCKED=1 "$TMP/fake_root/tests/adb/t26.sh" untrusted >/dev/null 2>&1; then
    fail "t26.sh untrusted must fail (not NA) when DoT fails"
fi

# Regression diff: previous green log has PASS trusted:T31; fail T31 now and verify regression fails
printf '#!/usr/bin/env bash\necho "FAIL T31: mock"\nexit 1\n' > "$TMP/fake_root/tests/adb/t31.sh"
if "$TMP/fake_root/tests/adb/run.sh" --trust trusted --apk "$FAKE_APK" > "$TMP/reg.out" 2>&1; then
    fail "run.sh should fail on PASS -> FAIL regression"
fi
assert_grep "REGRESSION PASS -> FAIL: trusted:T31" "$TMP/reg.out" "missing regression diagnostic"

# No device -> exit 2
sed -i 's/DEV_ATTACHED="1"/DEV_ATTACHED="0"/' "$MOCK_STATE"
set +e; "$TMP/fake_root/tests/adb/run.sh" --trust trusted --apk "$FAKE_APK" >/dev/null 2>&1; rc=$?; set -e
[ "$rc" -eq 2 ] || fail "expected exit 2 when no device attached, got $rc"

echo "[6/6] Verify no bare adb invocations in scripts under tests/adb/"
for f in "$ROOT"/tests/adb/*.sh; do
    [ "$(basename "$f")" = "lock.sh" ] && continue
    if grep -nE '(^|[;&|[:space:]])adb[[:space:]]' "$f" | grep -vE 'ADB_LOCK|lock\.sh|^[[:space:]]*#'; then
        fail "bare adb call found in $f"
    fi
done
echo "PASS: test_adb_harness.sh (full harness)"
