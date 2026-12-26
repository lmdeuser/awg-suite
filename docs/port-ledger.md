# Port ledger

Every behaviour ported from a reference must be listed here: reference file and
function, the vectors that pin it, and the destination module. An unlisted port is
a review reject (SPEC 19.1 rule 4, 19.4).

References:
- `nm-amneziawg`: `~/apps/networkmanager-amneziawg` (`v1.0.19`, `a8c6710`)
- `homegw`: `~/apps/homegw-public` (`2.9.142`)
- `libagw`: `~/apps/AmneziaVPN/vendor/src/libagw`

| Behaviour | Reference | Vectors | Destination |
|-----------|-----------|---------|-------------|
| decision order, steps 1-13 | `nm-amneziawg:src/policyd/nftables_mgr.py`: `render_ruleset` (`output_mark`); `daemon.py`: `_build_nft_config`, `_effective_flags`; `audit.py`: `evaluate_policy_decision` | T1, T2, T29 | `core/policy/src/policy.cpp` |
| mark/decision/table/rule mapping | `nm-amneziawg:src/policyd/nftables_mgr.py`: `MARK_*`; `routing_mgr.py`: `TABLE_*`, `RULE_PREF_*` | T29 | `core/policy/include/policy/marks.hpp` |
| RU CIDR interval compile | `nm-amneziawg:src/policyd/daemon.py`: `_compile_ipv4_intervals`, `_ipv4_in_intervals` | T29 | `core/policy/src/intervals.cpp` |
| feed gates and atomic publish | `nm-amneziawg:src/policyd/ru_feed.py`: `parse_and_validate_prefixes`, `publish_ru_prefixes`, `validate_feed_url`, `_HttpsOnlyRedirectHandler`, `rollback_ru_table` | T9, `tests/host/feed/test_ru_feed.cpp` | `core/feed/src/{ru_feed,ru_publish}.cpp` |
| domain trie and direction resolution | `nm-amneziawg:src/unbound/awg_dns_nft.py`: `SuffixTrie`, `DomainRuleCache.get_policy`, `process_dns_reply`, `_is_shared_cdn_ip`, `_is_routable_domain_ip`, `_is_public_ru_tld_ipv4`; `daemon.py`: `handle_dns_nft_packet` | T10, T29 | `core/policy/src/policy.cpp (Rules::learn)` |
| CDN exclusion ranges and warning | `nm-amneziawg:src/unbound/awg_dns_nft.py`: `CLOUDFLARE_SHARED_CDN_V4`; `policy_rules.py`: `CLOUDFLARE_IPV4_NETWORKS`, `check_cloudflare_shared_cdn`; `homegw:vpn_policy.py`: `_shared_cdn_warnings` | T29 | `core/policy/src/policy.cpp (public_non_cdn)` |
| TTL bounds and fail-closed DNS sync | `nm-amneziawg:src/unbound/awg_dns_nft.py`: `MIN_RELATIVE_TTL`, `MAX_RELATIVE_TTL`, `MAX_RU_TLD_TTL`, `compute_relative_ttl`, `extract_ips_from_wire`, `_fail_servfail` | T29 | `core/resolver/src/learn.cpp` |
| root forward rendering and tunnel DNS | `nm-amneziawg:src/policyd/unbound_mgr.py`: `render_root_forward_include`, `select_internal_tunnel_dns`, `is_internal_tunnel_dns`, `select_root_dot_upstreams`, `root_dot_reachable`, `render_split_dns_include`, `render_horizon_include` | T3, T26 | `core/resolver/src/forward.cpp` |
| horizon probe and standby decision | `nm-amneziawg:src/policyd/horizon_probe.py`: `parse_horizon_conf`, `extract_spki_der_from_cert`, `compute_spki_sha256_pins`, `normalize_spki_pin`, `probe_tls_spki_pin`, `HorizonProber.evaluate`; `daemon.py`: `_effective_flags` | T10, T11, `tests/host/horizon/test_horizon_{conf,probe,evaluate}.cpp` | `core/horizon/src/{conf,spki_pin,tls_probe,evaluate,horizon}.cpp` |
| exception merge and IDNA normalization | `nm-amneziawg:src/policyd/policy_rules.py`: `merge_ru_and_exceptions`, `parse_direct_exceptions`, `normalize_direct_target`, `normalize_domain`, `normalize_host`, `display_host` | T29 | `core/policy/src/exceptions.cpp` |
| guards: plain DNS, DoT, DoH, canary | `nm-amneziawg:src/policyd/nftables_mgr.py`: `render_ruleset` (`local_dns_enforce`, `wan_dns_guard`); `policy_rules.py`: `parse_doh_endpoints`; `data/unbound/unbound-awg.conf`: `use-application-dns.net.` | T4, T7 | `core/resolver/src/guards.cpp` |
| IPv6 suppression | `nm-amneziawg:src/policyd/nftables_mgr.py`: `ipv6_block`, `ipv6_vpn_guard`; `unbound_mgr.py`: `do-ip6: no`, `block_aaaa` | T5, T6 | `core/net/src/ipv6.cpp` |
| MSS clamp values | `nm-amneziawg:src/policyd/policy_rules.py`: `PolicyConfig.mss_clamp`, `parse_policy_conf`; `daemon.py`: `_build_nft_config`; `homegw:etc/pf.conf.sample`: `max-mss 1240` | T29 | `core/net/src/mss.cpp` |
| policy.conf parser and defaults | `nm-amneziawg:src/policyd/policy_rules.py`: `parse_policy_conf`, `PolicyConfig`, `parse_upstream_spec`, `validate_unbound_user` | `tests/host/policy/test_policy_conf.cpp` | `core/policy/src/config.cpp` |
| split-dns.conf and forbidden zones | `nm-amneziawg:src/policyd/policy_rules.py`: `parse_split_dns`, `normalize_split_domain`, `FORBIDDEN_SPLIT_ZONES`, `DEFAULT_SPLIT_UPSTREAMS` | T3, T12, tests/parity/m1/split_dns_vectors.json | `core/resolver/src/split_dns.cpp` |
| doh-endpoints parser and validation | `nm-amneziawg:src/policyd/policy_rules.py`: `parse_doh_endpoints`, `data/etc/doh-endpoints`; `homegw:etc/homegw/doh-endpoints` | T4, tests/parity/m1/doh_endpoints_vectors.json | `core/resolver/src/doh_list.cpp` |
| app-split parser and profile merge | `nm-amneziawg:src/policyd/policy_rules.py`: `parse_app_split`; `daemon.py`: `_parse_profile_split_apps` | `tests/host/policy/test_app_split.cpp` | `core/policy/src/app_split.cpp` |
| split_mode aliases and effective flags | `nm-amneziawg:src/policyd/daemon.py`: `normalize_split_mode`, `_SPLIT_MODE_ALIASES`, `_effective_flags`; `src/core/awg_profile.cpp`: `split_mode_from_string` | `tests/host/policy/test_mode.cpp` | `core/policy/src/mode.cpp` |
| profile split_routes parsing | `nm-amneziawg:src/policyd/daemon.py`: `_parse_profile_split_routes` | `tests/host/policy/test_split_routes.cpp` | `core/policy/src/split_routes.cpp` |
| bootstrap DoT resolver and endpoint cache | `nm-amneziawg:src/policyd/bootstrap_dns.py`: `parse_bootstrap_servers`, `resolve_via_server`, `resolve_endpoint_bootstrap`, `read_endpoint_cache`, `write_endpoint_cache`; `nm-amneziawg-helpers.hpp`: `build_dns_a_query` | T12, tests/parity/m1/bootstrap_vectors.json | `core/bootstrap/src/dot_bootstrap.cpp` |
| kill switch and standby release | `nm-amneziawg:src/policyd/nftables_mgr.py`: `kill_switch`; `daemon.py`: `_effective_flags`, `handle_command("tunnel_down")` | T13, `tests/host/policy/test_kill_switch.cpp` | `core/policy/src/kill_switch.cpp` |
| AWG profile parser and 3.1 hazard guard | `nm-amneziawg:src/core/awg_profile.cpp`: `parse_conf`, `validate_profile`, `parse_cps_tags`, `has_awg31_packet_loss_combo`, `Uint32Range`, `Uint16Range`; `homegw:writers/vpn.py` | T32, tests/parity/m2/awg_profile_vectors.json | `core/awg/src/profile.cpp` |
| Amnezia .vpn / vpn:// / .backup codec | `nm-amneziawg:src/core/amnezia_codec.cpp`: `import_profile_auto`, `decode_vpn_uri`, `quncompress`, `parse_vpn_json`, `extract_awg_profile`, `parse_container_last_config` | T32, tests/parity/m2/amnezia_codec_vectors.json | `core/awg/src/codec.cpp` |
| pre-handshake send_payload knock | `nm-amneziawg:src/core/awg_profile.cpp`: `validate_send_payload_tags`; `nm-amneziawg-helpers.hpp`: `expand_send_payload_tokens`, `execute_send_payload_step` | T33, tests/parity/m2/send_payload_vectors.json | `core/awg/src/send_payload.cpp` |
| Doze-aware handshake watchdog and 6-state path | `nm-amneziawg:src/nm-plugin/nm-amneziawg-helpers.hpp`: `evaluate_watchdog_tick`; `homegw:adapters/vpn_path.py`: `classify`; `homegw-watchdog.sh`: `check_iface` (RU allowlist) | T36, tests/parity/m2/watchdog_vectors.json | `core/awg/src/watchdog.cpp` |
| Gateway bootstrap and protected config/secret storage | `libagw/cabi/agw.h`: config JSON contract; `libagw/gateway/state.go`: `ExportState`, `ImportState` | `GatewayConfigTest`, `GatewayConfigStoreTest` | `app/.../gateway/GatewayConfigStore.kt` |
| Amnezia Premium Gateway client, protected HTTP dialer and S3 failover | `nm-amneziawg:src/server-mgr/gateway_client.cpp`; `libagw/gateway/{client,envelope,bypass,storage,state}.go`; `libagw/cabi/agw.h` | `gateway_bridge_test.go`, `t_gateway_bootstrap.sh` transport section, upstream `libagw/gateway` tests | `app/go/awgbridge/gateway_{client,abi,cabi,selftest}.go` |
| Gateway X25519 key generation and secure key handling | `nm-amneziawg:src/server-mgr/gateway_client.cpp`: `generate_x25519_keypair`, `GeneratedX25519::cleanse_private` | `test_x25519.cpp` | `core/gateway/src/x25519.cpp` |
| Subscription services, quota, config, Captcha, native export, revoke and renewal | `nm-amneziawg:src/server-mgr/gateway_client.cpp`: `fetch_services`, `fetch_account_info`, `fetch_config`, `fetch_native_config`, `revoke_config`, `is_key_expiring_soon_at` | T34, `SubscriptionClientTest`, `SubscriptionSelfTest` | `app/.../gateway/subscription/SubscriptionClient.kt` |
| read-only explain and audit | `nm-amneziawg:src/policyd/audit.py`: `explain_dns_domain`, `evaluate_policy_decision`, `run_audit`, `run_explain` | T1, T2, `tests/host/ctrl/test_explain_audit.cpp` | `core/ctrl/src/explain.cpp` |
| RU mobile adblock-extra and feed-drop/shrink guards | `homegw:etc/homegw/adblock-extra`; `sbin/homegw-adblock-update.sh`: `SOURCES_OK`, `MIN_RATIO=50`; `adblock.py`: `dns_probe` | `test_filter.cpp`, `tests/host/feed/test_adblock_probe.cpp`, `AdblockFeedGuardTest` | `core/feed/src/{feed,adblock_probe}.cpp`, `core/filter/src/filter.cpp` |
| Self-Hosted ServerDeployer and PeerRegistry | `nm-amneziawg:src/server-mgr/{server_deployer,peer_registry}.cpp`; `amnezia-client:client/server_scripts/setup_host_firewall.sh` (#3547) | `test_selfhosted.cpp` | `core/service/src/{server_deployer,peer_registry}.cpp` |

Rule: a row is added in the same commit as the test that pins it. Vectors land
first; if a vector does not exist yet, the row stays with `Vectors: TODO (...)`
and the ticket cannot be `done` (enforced by `tools/ledger_check.py`).
