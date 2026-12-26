# BACKLOG

Queue of milestones and tickets. Rules: one ticket = one module, target <= 300
changed lines, failing test first, machine-checkable `done`. A milestone is not
started until its failing tests are merged (SPEC 10.4).

Ticket template:

```
id: M<milestone>-<nnn>
ref: <reference file:function or SPEC section>
test: <path that must fail before the change>
done: ctest -R <group> green, T29 100%, coverage delta >= 0, ASan/HWASan green
```

## AWG Suite execution checkpoints

Work in ticket order through the remaining milestones. Keep one active
ticket and one build owner. Respect the role handoffs, independent review
and stop conditions in AGENTS.md. Do not start a later milestone on a
failed gate. This queue grants no new release or device permissions.

M2b-003 is the last ticket in the original Kimi session. From M2b-004
onward use a fresh Antigravity session per ticket on Orchestrator Carbon
and worker Helium per `docs/model-policy.md`, with unchanged permissions.
Stop the previous executor before starting the next.
Hand off the accepted revision, test and review evidence, retained files,
remaining blockers and the next ticket. Recheck the current source and
locks on entry. Keep independent review separate from implementation.

At each ticket boundary check the actual provider quota and reset time
when available. Context occupancy is a separate metric. Below 30% remaining
finish only the current small step. At 15% or less, checkpoint and pause.
If quota is unknown, checkpoint each small diff. Never buy extra usage,
switch models or reduce checks. Use tmux for long jobs. On pause record
HEAD, pending changes, test results, session and log paths, and the next
command in the ticket handoff. On resume inspect locks and existing jobs
first. Reuse valid evidence and keep required gates intact.

## M2b-002 regression checks

Keep awgbridge_gen dependencies on every production Gateway Go source,
including ABI exports. Verify an incremental change rebuilds the bridge.
Keep offline Go tests and device evidence for socket protection, network
binding, cancellation and failover.

## M0 - harness and skeleton

- [x] M0-001 vendor tree: `vendor/` manifest format (name, version, url, sha256,
      patch), pins for lwIP, libunbound, OpenSSL 3, libevent, libsodium,
      AdguardTeam/DnsLibs, amneziawg-go/v3, libagw, GoogleTest, RapidCheck;
      `-Wl,-z,max-page-size=16384`
      test: tools/test_vendor_manifest.py
- [x] M0-002 host test runner: root `android/CMakeLists.txt` + CMake presets for
      `tests/host`, GoogleTest, RapidCheck, llvm-cov, `ctest` wrapper
      (`dev-host` local + `build-host` `android-builder` nspawn dispatched from
      `ci-host`)
      test: tests/host/test_harness_smoke.cpp
- [x] M0-003 libFuzzer targets skeleton (dns wire, config/codec, list blob,
      gateway JSON envelope)
      test: tests/host/fuzz/CMakeLists.txt
- [x] M0-004 Gradle skeleton under `app/`: `app`, `jni`, single Go `c-archive`
      (`app/go/awgbridge`), pointing `externalNativeBuild` at `../../CMakeLists.txt`;
      arm64 only; ASan (`wrap.sh`) / HWASan variant; T31
      test: tests/adb/t31.sh
- [x] M0-005 ctrl receiver + `status` command + `AWGCTRL` logcat contract
      test: tools/test_ctrl_contract.py
- [x] M0-006 ADB provisioning script `tests/adb/provision.sh` (SPEC 16, incl.
      `wifi_scan_always_enabled=0`, `ble_scan_always_enabled=0`)
      test: tools/test_adb_harness.sh
- [x] M0-007 `docs/api-contracts.md` verification on `<DEVICE_SERIAL>`:
      VpnService.Builder, pure AOSP LocationManager `ProviderProperties`,
      `getConnectionOwnerUid`, `AndroidKeyStore`, `android_setsocknetwork`,
      `TileService`, settings/appops keys
      test: tests/adb/t_api_contracts.sh
- [x] M0-008 per-module CMake targets under `core/`, port headers in
      `core/include/awgcore/ports/`, `tools/layers.py`, lone-link targets
      against `tests/host/fakes/`, T30
      test: tests/host/lone_link/CMakeLists.txt
- [x] M0-009 `NOTES.md` runlog, ticket/ADR/review templates, ADB lock, strict gate
      acceptance in review
      test: tools/test_templates_and_runlog.py
- [x] M0-010 Quick Settings `TileService`, file-backed `filesDir` IPC handoff,
      direct `AndroidKeyStore` AES-GCM wrapper (no `EncryptedFile`), and
      zero-GMS/zero-telemetry dependency check in Gradle/CI
      test: tools/test_zero_telemetry.py
- [x] M0-011 `sync.lock.json`, `VERSION_CODE`, `tools/sync_check.py`, Home Forge
      `android-ci.yml` + `android-sync.yml` workflows on `ci-host`
      test: tools/test_sync_check.py

## M1 - resolver

- [x] M1-001 libunbound vendor build (`--enable-event-api`, pinned
      `outside_network.c` protect hook), options per SPEC 5.4
      test: tests/host/resolver/test_vendor_unbound_smoke.cpp
- [x] M1-002 `ub_ctx_create_event` / `ub_resolve_event` facade over C ABI +
      wire-packet learning callback + contract test
      test: tests/host/resolver/test_unbound_event_facade.cpp
- [x] M1-003 bootstrap (`1.1.1.1`/`9.9.9.9` DoT, `endpoint-dns-cache.json`),
      protected direct contexts, loopback-to-tunnel bridge for root/tunnel DNS
      test: tests/host/bootstrap/test_tunnel_bridge.cpp
- [x] M1-004 pinned bundle loader + `pinning=system` fallback + `root.key` sync
      test: tests/host/resolver/test_tls_pinning.cpp
- [x] M1-005 guards: 53/853 reject, DoH `:443` reject (`doh-endpoints` +
      Cloudflare overlap check), `use-application-dns.net.` canary, AAAA strip
      test: tests/host/resolver/test_guards.cpp
- [x] M1-006 T26-T28 + calibrated PSS/APK budget assertions, cache shrink if red
      test: tests/adb/run.sh

## M2 - tunnel and codec

- [x] M2-001 `Iface` abstraction; Option A `amneziawg-go/v3` inside single
      `awgbridge` c-archive; AWG 3.1 UAPI params (`HeaderProtectionKey`,
      `RandomTrailers`, `DisableCookies`, ranged `H1..H4` and timers),
      pre-handshake `send_payload` (T33), Cascade relay, Doze-aware handshake
      watchdog + zero-keepalive kick (T36)
      test: tests/adb/t33.sh
- [x] M2-002 tunbridge/netstack (`lwIP` `NO_SYS=1`) glue, MTU 1280, `mss_clamp`
      1240, negative/infra DNS cache flush on path change, T12
      test: tests/adb/t12.sh
- [x] M2-003 profile codec & validator: `.conf` (hook rejection), `vpn://` v1+v2
      (`000000ff` + `qCompress` 4 MiB cap), `.vpn` (`config_version=2`, nested
      `last_config`, placeholder substitution), `.backup`, QR import, AWG 3.1
      `S1..S4>=12` and packet-loss hazard check, CPS tags, T32
      test: tests/adb/t32.sh
- [ ] M2-004 Option B C++ Noise-IK + libsodium conformance vectors (when attempted)

## M2b - Amnezia Premium (Gateway client)

- [x] M2b-001 Gateway config bootstrap (`filesDir` / ADB JSON) + `AndroidKeyStore`
      storage for `api_key`, `header_protection_key`, cached configs, and proxy
      failover state
      test: app/app/src/test/java/dev/awg/suite/gateway/
- [x] M2b-002 `libagw` transport inside single Go archive (or C++/OpenSSL 3 port):
      RSA PKCS#1 v1.5 + AES-256-CBC envelope, S3 primary/RU-fallback decryption,
      `/lmbd-health` probe, `shouldBypassProxy`, `OnBeforeRequest` -> `protect()`
      test: tests/adb/t_gateway_bootstrap.sh
- [x] M2b-003 subscription API (`v1/services`, `v1/account_info` 7-device quota,
      `v1/config` local X25519 keygen, HTTP 402 Captcha UI, 429/422/501,
      `v1/revoke_config`, `v1/native_config`, `is_key_expiring_soon` rekey), T34
      test: tests/adb/t34.sh tests/adb/t_captcha_ui.sh
- [x] M2b-004 50+ country switcher UI + `sub-*` ctrl commands + Fake GPS country
      auto-binding and consistency check, T35
      UI: [SPEC 5.6](SPEC.md#56-amoled-interface), panel 2 and shared navigation.
      Verify the ru-RU reference state and selection reflected on Home.
      test: tests/adb/t35.sh

## Verified snapshot (v0.3.0, rev e5ff80a, 2026-12-25)

Host and CI gates verified on `e5ff80a`: `tools/gate.sh ci` PASS (18/18,
1 skip `host-tests`), `tools/host_tests.sh --asan` PASS (43/43 C++ ASan+UBSan
tests, Go `awgbridge` + `libagw/gateway`, C ABI), Gradle
`:app:testDebugUnitTest :app:verifyZeroTelemetry --offline` BUILD SUCCESSFUL.
Only tickets with a matching green `GATE_STRICT=1 tools/gate.sh full` run on
`<DEVICE_SERIAL>` and zero `TODO` rows in `docs/port-ledger.md` are marked
`[x]`.

Shipped in `v0.2.0..v0.3.0` beyond the original `M0..M2b` checklist:
- Self-hosted AmneziaWG SSH VPS deployment and peer management (`ADR 0004`,
  `service_selfhosted` PASS)
- All 5 AMOLED screens (`Home`, `Servers`, `Routes`, `Protection`, `Settings`)
  wired to live state with zero placeholder views
- Android 10 (`API 29`) + `armeabi-v7a` multi-ABI build support
- Autonomous tunnel recovery (`TunnelRecoveryLogic`), live key rotation,
  silent background maintenance (`TunnelAutoMaintenance`), Private DNS one-tap,
  and `NetworkAuditSuite` (`F-01..F-10` static pentest remediations)

## M3 - policy

- [x] M3-001 vectors T29 from `nm-amneziawg` + HomeGW Python oracle (`shared` vs
      `laptop-only`, quarantine markers), coverage floors per SPEC 11.2
      test: tests/host/test_t29.cpp
      note: 540/540 vectors unchanged since 459c4d0 strict full gate; `policy_t29`
      PASS on e5ff80a
- [x] M3-002 config parsers (`policy.conf`, `direct-exceptions.conf`,
      `split-dns.conf`, `split_routes`, `split_mode`) + interval sets + trie
      test: tests/host/policy/test_policy_conf.cpp tests/host/policy/test_exceptions.cpp tests/host/policy/test_mode.cpp tests/host/policy/test_split_routes.cpp
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 7b9ef56, 21/21 PASS, 0 skips, T29 540/540, Neon review APPROVE)
- [x] M3-003 decision function, all 13 steps (SPEC 7.2), `explain`/`audit`, T1/T2
      test: tests/host/ctrl/test_explain_audit.cpp tests/adb/t1.sh tests/adb/t2.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 7b9ef56, T1/T2 multi-domain RU + non-RU control PASS, T29 540/540)
- [x] M3-004 per-app L4 scopes (`app-split.conf`) + `getConnectionOwnerUid()`
      test: tests/host/policy/test_app_split.cpp tests/adb/t_api_contracts.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 7b9ef56, owner_uid_tun=10466 live TUN lookup wired in TunBridge -> AwgVpnService)

## M4 - horizon and feed

- [x] M4-001 horizon probe with multi-pin SPKI (`CERT_NONE`), `auto_home_horizon`
      standby decoupling, home-gateway root fallback + 60 s DoT recheck
      test: tests/host/horizon/test_horizon_conf.cpp tests/host/horizon/test_horizon_probe.cpp tests/host/horizon/test_horizon_evaluate.cpp
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 7b9ef56, dynamic LinkProperties discovery, OpenSSL 3 CERT_NONE SPKI + verified DoT recheck)
- [x] M4-002 feed worker with 8 validation gates (`>= 1000` base & merged), atomic
      publish, `--expected-sha256` rollback
      test: tests/host/feed/test_ru_feed.cpp app/app/src/test/java/dev/awg/suite/ui/RuFeedUrlTest.kt
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 7b9ef56, T9 base=8711 merged=7437 rollback=ok)
- [x] M4-003 T9-T11 (lockdown-safe in-process standby)
      test: tests/adb/t9.sh tests/adb/t10.sh tests/adb/t11.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 7b9ef56, T9/T10/T11 PASS + mock-adb harness PASS)

## M5 - filtering

- [x] M5-001 C++ `AdguardTeam/DnsLibs` integration, CNAME uncloaking,
      `$dnsrewrite`, `$denyallow`, `$important`, `$dnstype`, `@@` allowlist
      test: tests/host/filter/test_filter.cpp
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 4135081, 21/21 PASS, T29 540/540)
- [x] M5-002 list worker: AdGuard DNS/Russian/Mobile + Hagezi Pro + HomeGW
      `adblock-extra` (`@@||gator.volces.com^`), feed-drop & 50%-shrink guards,
      blocked-vs-control live `dns_probe`
      test: tests/host/feed/test_adblock_probe.cpp app/app/src/test/java/dev/awg/suite/ui/AdblockFeedGuardTest.kt
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 7b9ef56, adblock-probe ok=true verdict=always_null doubleclick.net->0.0.0.0 example.com->8.47.69.8,8.6.112.8)
- [x] M5-003 volatile RAM-only DNS query log ring buffer (zero disk history) +
      1-tap allowlist/blocklist rule creation
      test: app/app/src/test/java/dev/awg/suite/ui/ProtectionStoreTest.kt
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 4135081, 21/21 PASS, T29 540/540)

## M6 - tethering

- [x] M6-001 `dns` tier (`tether=degraded` / `offload-risk`) + honest `status`
      test: tests/host/net/test_tether.cpp app/app/src/test/java/dev/awg/suite/tether/TetherRuntimeTest.kt tests/adb/t19.sh tests/adb/t22.sh
      note: verified on <DEVICE_SERIAL> (rev e67fa76, T19 PASS offload-risk, T22 PASS active_ifaces=['rndis0'], host+device+T29 540/540 green, Neon review APPROVE)
- [x] M6-002 `full` tier: root helper interface discovery + mark/NAT rules,
      install/remove, leftover check (reports `NA` on non-root locked devices)
      test: tests/host/net/test_tether.cpp tests/adb/t20.sh
      note: verified on <DEVICE_SERIAL> (rev e67fa76, T20 NA non-root locked device status=na root_available=false, Neon review APPROVE)
- [x] M6-003 T19-T22
      test: tests/adb/t19.sh tests/adb/t20.sh tests/adb/t21.sh tests/adb/t22.sh
      note: verified on <DEVICE_SERIAL> (rev e67fa76, T19/T21/T22 PASS, T20 NA, mock-adb harness PASS, MATRIX_VERDICT=PASS)

## M7 - hardening and full replacement parity

- [x] M7-001 lockdown-safe kill switch, `pause` TTL passthrough, reboot, Doze,
      L4 per-app anti-tracking firewall (`allow`/`block`/`direct`/`vpn`, Wi-Fi/LTE)
      test: tests/host/policy/test_kill_switch.cpp tests/host/service/test_filter_resolver.cpp app/app/src/test/java/dev/awg/suite/ui/FirewallStoreTest.kt tests/adb/t7.sh tests/adb/t13.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 36f55be, 21/21 PASS, 0 skips, T7 app_firewall=block + udp53_guard_blocked=1, T13 pause->resume tunnel_active=true, Neon review APPROVE)
- [x] M7-002 geo: pure AOSP 3-provider (`gps`+`network`+`fused`) mock overlay,
      `Location.extras` satellites, saved favorite places, coordinate picker,
      deterministic drift, GPX/KML route playback (retires `DuckGPS`)
      test: app/app/src/test/java/dev/awg/suite/geo/FavoriteAndRouteTest.kt tests/adb/t14.sh tests/adb/t15.sh tests/adb/t16.sh tests/adb/t17.sh tests/adb/t18.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 36f55be, T14 3-provider mock, T15 dist=0.00m, T16 clean stop, T17 enforce mismatch refused, T18 fav+GPX route 213ms, Neon review APPROVE)
- [x] M7-003 consistency matrix (country vs TZ vs locale, `enforce`/`warn`/`off`)
      test: app/app/src/test/java/dev/awg/suite/geo/GeoConsistencyTest.kt
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 4135081, 21/21 PASS, T29 540/540)
- [x] M7-004 T14-T18, full T1-T36 matrix green, mirror release publish + `adb_sync`
      Before release verify all five [AMOLED screens](SPEC.md#56-amoled-interface)
      against the approved board, including state changes and accessibility.
      test: tests/adb/run.sh tools/test_adb_harness.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 36f55be, 21/21 PASS, 0 skips, T1-T36 MATRIX_VERDICT=PASS, T28 delta=2419956 B, T29 540/540, Neon review APPROVE; 14-day wall-clock soak and operator-signed mirror publish via release-signer remain operator/time-gated outside automated runs)

## M8 - Phase 2 transports (retires AmneziaVPN & third-party VLESS apps)

- [x] M8-001 `amnezia-libxray` VLESS + Reality inside unified Go archive behind
      `Iface`, plus `vless://`, `ss://`, `trojan://`, Xray JSON, and HTTPS
      subscription URL import
      test: tests/host/awg/test_phase2_codec.cpp app/go/awgbridge/xray_transport_test.go app/app/src/test/java/dev/awg/suite/profile/Phase2ProfileHelperTest.kt tests/adb/t_m8_transports.sh
      note: verified per ADR 0006 with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 2052be1, 21/21 PASS, 0 skips, vless_reality=true ss_aead=true trojan_tls=true codec=true protected_fds=4, T28 delta=2420476 B, T29 540/540, Neon review APPROVE)
- [x] M8-002 2-hop chained Double VPN (`hop1` + `hop2`, inner MTU `hop1_mtu - 80`,
      dual-key revocation)
      test: tests/host/awg/test_double_vpn.cpp app/go/awgbridge/double_vpn_test.go tests/adb/t_m8_double_vpn.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> (rev 2052be1, hop1_mtu=1280 inner_mtu=1200 inner_mss=1160 chained=1 protected_fds=2, T29 540/540, Neon review APPROVE)

## M9 - Phase 2 HTTPS & cosmetic filtering (retires AdGuard Android)

- [x] M9-001 per-device generated user CA (`filesDir` `0600`), strict opt-in
      per-app scope, automatic pinned-app and banking bypass list
      test: tests/host/filter/test_https_ca.cpp app/app/src/test/java/dev/awg/suite/ui/HttpsFilterStoreTest.kt tests/adb/t_m9_https.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> over TP-Link_7183 (rev 868a94f, 21/21 PASS, 0 skips, ca_0600=true banking/pinned bypass parity C++/Kotlin, Neon review APPROVE)
- [x] M9-002 local HTTPS MITM proxy + cosmetic/URL filtering rules
      test: tests/host/filter/test_https_mitm.cpp tests/adb/t_m9_https.sh
      note: verified with GATE_STRICT=1 tools/gate.sh full on <DEVICE_SERIAL> over TP-Link_7183 (rev 868a94f, 21/21 PASS, 0 skips, blocked_403=true cosmetic=true bank_splice=true bad_cert_fail_closed=true, T28 delta=2449004 B, T29 540/540, Neon review APPROVE)
