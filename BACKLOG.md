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

## M3 - policy

- [ ] M3-001 vectors T29 from `nm-amneziawg` + HomeGW Python oracle (`shared` vs
      `laptop-only`, quarantine markers), coverage floors per SPEC 11.2
- [ ] M3-002 config parsers (`policy.conf`, `direct-exceptions.conf`,
      `split-dns.conf`, `split_routes`, `split_mode`) + interval sets + trie
- [ ] M3-003 decision function, all 13 steps (SPEC 7.2), `explain`/`audit`, T1/T2
- [ ] M3-004 per-app L4 scopes (`app-split.conf`) + `getConnectionOwnerUid()`

## M4 - horizon and feed

- [ ] M4-001 horizon probe with multi-pin SPKI (`CERT_NONE`), `auto_home_horizon`
      standby decoupling, home-gateway root fallback + 60 s DoT recheck
- [ ] M4-002 feed worker with 8 validation gates (`>= 1000` base & merged), atomic
      publish, `--expected-sha256` rollback
- [ ] M4-003 T9-T11 (lockdown-safe in-process standby)

## M5 - filtering

- [ ] M5-001 C++ `AdguardTeam/DnsLibs` integration, CNAME uncloaking,
      `$dnsrewrite`, `$denyallow`, `$important`, `$dnstype`, `@@` allowlist
- [ ] M5-002 list worker: AdGuard DNS/Russian/Mobile + Hagezi Pro + HomeGW
      `adblock-extra` (`@@||gator.volces.com^`), feed-drop & 50%-shrink guards,
      blocked-vs-control live `dns_probe`
- [ ] M5-003 volatile RAM-only DNS query log ring buffer (zero disk history) +
      1-tap allowlist/blocklist rule creation

## M6 - tethering

- [ ] M6-001 `dns` tier (`tether=degraded` / `offload-risk`) + honest `status`
- [ ] M6-002 `full` tier: root helper interface discovery + mark/NAT rules,
      install/remove, leftover check (reports `NA` on non-root locked devices)
- [ ] M6-003 T19-T22

## M7 - hardening and full replacement parity

- [ ] M7-001 lockdown-safe kill switch, `pause` TTL passthrough, reboot, Doze,
      L4 per-app anti-tracking firewall (`allow`/`block`/`direct`/`vpn`, Wi-Fi/LTE)
- [ ] M7-002 geo: pure AOSP 3-provider (`gps`+`network`+`fused`) mock overlay,
      `Location.extras` satellites, saved favorite places, coordinate picker,
      deterministic drift, GPX/KML route playback (retires `DuckGPS`)
- [ ] M7-003 consistency matrix (country vs TZ vs locale, `enforce`/`warn`/`off`)
- [ ] M7-004 T14-T18, full T1-T36 matrix green, mirror release publish + `adb_sync`
      Before release verify all five [AMOLED screens](SPEC.md#56-amoled-interface)
      against the approved board, including state changes and accessibility.

## M8 - Phase 2 transports (retires AmneziaVPN & third-party VLESS apps)

- [ ] M8-001 `amnezia-libxray` VLESS + Reality inside unified Go archive behind
      `Iface`, plus `vless://`, `ss://`, `trojan://`, Xray JSON, and HTTPS
      subscription URL import
- [ ] M8-002 2-hop chained Double VPN (`hop1` + `hop2`, inner MTU `hop1_mtu - 80`,
      dual-key revocation)

## M9 - Phase 2 HTTPS & cosmetic filtering (retires AdGuard Android)

- [ ] M9-001 per-device generated user CA (`filesDir` `0600`), strict opt-in
      per-app scope, automatic pinned-app and banking bypass list
- [ ] M9-002 local HTTPS MITM proxy + cosmetic/URL filtering rules
