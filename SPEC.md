# Android AmneziaWG suite with AdGuard-class filtering and split-horizon DNS - specification

Status: revised architecture baseline (pre-M0), no code yet.
Date: 2026-12-15.
Scope owner: standalone `awg-suite` project (companion Android client for the `nm-amneziawg` policyd stack and HomeGW gateway).

## 1. Purpose

A single Android application, side-loaded over ADB or fetched from the local Home Forge mirror to a dedicated device, that replaces the whole function set of four products and one policy layer:

1. AdGuard-class DNS ad/tracker filtering using AdGuard's official C++ `AdguardTeam/DnsLibs` engine and ABP/`$`-modifier grammar (plus curated RU mobile telemetry rules from HomeGW).
2. AmneziaVPN and Amnezia Premium: the AmneziaWG (AWG 1.0/1.5/2.0/3.1 obfuscated WireGuard) client tunnel plus the Amnezia Premium Gateway client (RSA+AES wire crypto, S3 censorship-bypass failover, 50+ country locations, HTTP 402 Captcha UI, 7-device quota management, and automatic key rotation).
3. Unbound: validating DoT resolver (`libunbound` + OpenSSL 3 + `libevent`) with per-zone split-horizon behaviour.
4. The `nm-amneziawg-policyd` traffic policy - the same split logic that runs on the laptop and on the HomeGW home gateway: RU bypass, split-horizon DNS, trusted-home-horizon standby, DoT/DoH leak guards, IPv6 suppression, local resolution, and endpoint bootstrap.
5. A location overlay (Fake GPS) whose position is bound to the active exit and checked against timezone and locale.

The policy semantics and on-disk configuration formats MUST match both reference implementations (`networkmanager-amneziawg` v1.0.19 and `homegw-public` v2.9.142) where both apply, so a profile, its exception lists, and its verdicts are portable. Parity is a test artifact, not a promise (section 11.2), and repository versions are pinned in `sync.lock.json`. The runtime is a normal, non-root Android app; the build is NDK-only with one unified Go archive (`ADR 0002`).

### 1.1 Replacement parity matrix (zero-regression retirement targets)

The app is complete only when every replaced application on the reference device (`DOOGEE V Max Play`) can be retired without functional loss, using the retirement procedure below:

| Replaced package | Functional replacement scope | Ready at |
|---|---|---|
| `com.safisoft.fakelocation_duckgps` | Pure AOSP 3-provider mock (`gps`, `network`, `fused`) via `LocationManager`, saved favorite places, coordinate picker, bounded drift, GPX/KML route playback, Quick Settings toggle, VPN-exit country binding | `M7` |
| `org.amnezia.vpn` | AWG 1.0..3.1, `send_payload`, Cascade, Amnezia Premium (`libagw`/S3, 50+ countries, 402 Captcha, 7-slot revoke, auto-rekey), `.conf`/`.vpn`/`vpn://` v1+v2/`.backup`/QR import; plus `amnezia-libxray` VLESS+Reality & 2-hop Double VPN | `M2b` (AWG), `M8` (VLESS/2-hop) |
| `com.blancvpn.app`, `io.papervpn.android.app`, `app.libertyvpn.android` | `amnezia-libxray` inside the unified Go archive supporting `vless://`, `ss://`, `trojan://`, Xray JSON, and HTTPS subscription URL import | `M8` |
| `com.adguard.android`, `com.adguard.vpn` | `AdguardTeam/DnsLibs` DNS/tracker blocking + CNAME uncloaking + `adblock-extra` + volatile RAM-only DNS query log (1-tap allow/block) + L4 per-app anti-tracking firewall (`allow`/`block`/`direct`/`vpn`, Wi-Fi/cellular toggles inside `lwIP`); opt-in local HTTPS/cosmetic filtering with user CA & banking/pinned-app bypass | `M5`/`M7` (DNS+L4), `M9` (HTTPS/cosmetic) |

Retirement procedure (freeze, soak, retire):
1. The phase listed in `Ready at` is closed, and its device checks pass on the `untrusted` class (cellular stand-in), not only on the home contour.
2. Freeze, do not uninstall: use the device's built-in app freeze, or `adb shell pm disable-user --user <id> <pkg>`. Revert with `pm enable --user <id> <pkg>`. App data, keys and profiles stay intact for instant rollback.
3. Freeze in every Android user where the package is installed (`u0` and `u10` on the reference device).
4. Before freezing `com.safisoft.fakelocation_duckgps`, clear it from Developer options 'Select mock location app' (appop `MOCK_LOCATION`) so the mock slot is free for our app. Frozen VPN clients keep their system VPN profile. They must not be the always-on VPN app.
5. Soak: 14 days of daily use at home and outside (cellular and public Wi-Fi), with zero unfreezes needed. A single unfreeze to restore missing function resets the soak and files a parity bug against the owning phase.
6. After a clean soak, uninstalling is optional and is the owner's decision. A frozen app receives no updates, so update it before any long-term unfreeze.

Out of scope: `org.fptn.vpn` (FPTN, proprietary protocol) is not replaced; frozen by the owner on 2026-12-15 (u0; not installed in u10).

## 2. Scope, phases, and non-goals

### Phase 2 (M8-M9, explicitly scheduled after M0..M7)

- **M8 (`amnezia-libxray` + 2-hop Double VPN):** Xray VLESS + Reality fallback inside the single unified Go archive behind `Iface` (supporting `vless://`, `ss://`, `trojan://`, Xray JSON, and HTTPS subscription import) plus 2-hop chained AWG (`hop1` + `hop2`, dual X25519 keys, inner MTU `max(576, hop1_mtu - 80)`, dual-slot revocation).
- **M9 (Opt-in HTTPS and cosmetic filtering):** local HTTPS MITM proxy using a per-device generated user CA (`filesDir` `0600`, removed on uninstall), strictly opt-in per app (e.g. browsers) with automatic pinned-app and banking bypass so `com.adguard.android` can be fully retired.

### Non-goals

- Root-only mechanisms on the phone (`nftables`, `ip rule`, `fwmark`, kernel AmneziaWG module), except the optional `tether_mode=full` root helper on rooted devices.
- iOS, Android TV, ChromeOS.
- Reimplementation of AdGuard's parsing rules: DNS filtering uses `AdguardTeam/DnsLibs` directly so ABP, `$dnsrewrite`, `$denyallow`, and CNAME uncloaking match upstream.
- Substituting a "similar" policy logic: the decision order and file formats follow `networkmanager-amneziawg` and HomeGW.
- Play Store distribution and Play policy compliance beyond what side-loading needs.
- HTTPS MITM (AdGuard "HTTPS filtering" with installed CA) in MVP; DNS-level filtering only, MITM is a later phase.
- Per-app DNS filtering (`$app` modifier or `unfiltered` DNS scope in `app-split.conf`) for system `netd` queries on non-root Android: `netd` originates DNS sockets on behalf of all apps, so per-app DNS attribution is impossible without root.
- Multiple unrelated concurrent VPN profiles.
- IPv6 inside the tunnel (carrier IPv6 stays suppressed/isolated while VPN is active; v6 transport for the AWG endpoint is out of MVP unless configured explicitly).
- Desktop-only or legacy Amnezia features: local SOCKS5 browser proxy, OpenVPN, Cloak, IKEv2, MTProxy, Telemt (self-hosted AmneziaWG SSH VPS deployment and peer management are in scope per `docs/decisions/0004-self-hosted-and-single-tun-filtering.md`).
- Hiding `Location.isMock()` or forging hardware `GnssStatus` satellite constellations on non-root Android: AOSP `LocationManagerService` forces `isMock() == true` and exposes no public API for synthetic GNSS constellations.

## 3. Target environment

- Verified reference hardware passport (captured over USB ADB on `<DEVICE_SERIAL>`):
  - **Device:** `DOOGEE V Max Play` (`ZN139T_EEA`), SoC MediaTek Dimensity 7300 (`MT6878`), 8 cores (4x 2.5 GHz + 4x 2.0 GHz), `arm64-v8a` only.
  - **OS / Kernel:** Android 15 (`SDK 35`, VNDK 34), kernel `6.1.141`, `PAGESIZE=4096` (builds still enforce 16 KB ELF alignment for Android 15+ compatibility).
  - **Memory / Storage:** 16 GiB RAM (`15838980` kB), 466 GiB `/data` (`324` GiB free).
  - **Boot / Root / Keystore:** `boot_state=green`, `flash_locked=1`, `oem_unlock=0`, `no_root`, `strongbox=false` (TEE-backed `AndroidKeyStore`, no StrongBox).
  - **Services / Network:** Full GMS (`com.google.android.gms`), dual-SIM VoLTE/IMS + IWLAN (`NOT_VPN` IMS networks) + dual-stack IPv4/IPv6 LTE, BPF tethering offload enabled (`enableBpfOffload=true`), `private_dns_mode=off`.
  - **Multi-user:** Active users `u[0, 10]` (e.g. primary user + work/secondary profile). `VpnService` and `android:mock_location` appops are per-user; running the VPN and mock provider in `u0` does NOT cover apps in `u10` unless explicitly provisioned and running there too.
- Provisioning and verification channel: ADB (USB or Wi-Fi) plus signed release APKs published to `https://mirror.example/android/awg-suite/`. No Play Store, no MDM.
- The target user profile MUST have no other VPN app active: Android allows exactly one `VpnService` per user.

### 3.1 Device class

The app runs an in-process TCP/IP stack, a DNSSEC-validating resolver with encrypted upstreams, a Noise datapath, and packet filtering over every flow. That is a router workload, not a browser workload, so the floor is a real requirement.

| Item | Floor | Recommended / Reference (`V Max Play`) |
|------|-------|----------------------------------------|
| ABI | `arm64-v8a` only | `arm64-v8a` |
| Android | 13 | 14+ (15 on reference) |
| RAM | 4 GB | 6 GB+ (16 GB on reference) |
| CPU | 4 cores, 2 of them A76/A78-class | 8 cores, prime >= 2.4 GHz (MT6878) |
| Storage free | 300 MB | 1 GB+ |
| Interfaces | Wi-Fi AP + one uplink; USB-C OTG for `rndis0` | Wi-Fi AP + STA concurrency, USB-C |
| Thermal | 3 W sustained | 4.5 W sustained |
| Reference SoC | Snapdragon 6 Gen 1, Dimensity 810 | Dimensity 7300, Snapdragon 7 Gen 2 |

Excluded: 2 GB devices, Cortex-A53-only SoCs, `armeabi-v7a` only, devices without USB or Wi-Fi AP mode. Throughput gates: >= 50 Mbit/s sustained tunneled TCP on the recommended class, >= 25 Mbit/s on the floor, <= 512 concurrent flows with tethering enabled (32 per tethered client, oldest-idle evicted first).

## 4. Hard constraints that shape the design

1. Only one `VpnService` can be active per user. Filtering, tunnel, resolver, and policy MUST live in one process behind one tun file descriptor.
2. Android gives no per-destination routing marks to non-root apps. Direction must be decided in the app, per L4 flow, after DNS learning - same precedence as `policyd`, different carrier (in-process decision instead of `nft`/`ip rule`).
3. There is no kernel tun for the tunnel itself. `amneziawg-go` (or Option B C++ Noise-IK) runs in-process and is fed by a userspace stack (`lwIP`), not by a real kernel interface.
4. Forwarded traffic (tethering) does not consult the VPN routing table at all: without root policy routing, hotspot clients leave unencrypted by the physical interface while the phone itself is tunneled.
5. Tethering offload (e.g. `enableBpfOffload=true` on MT6878) can move forwarded packets in kernel/BPF without showing them to userspace.
6. Nothing merges without a test that failed first (section 10). Ports of existing behaviour carry the reference vectors.
7. The app's own direct/endpoint/bootstrap/gateway sockets MUST be `protect()`ed and bound via `android_setsocknetwork()`, otherwise the tunnel loops into itself or deadlocks.
8. Android system resolver (`netd`) is the DNS client for every app; it queries the DNS server advertised by `Builder.addDnsServer()`, so all resolution is captured at the tun - which also means `getConnectionOwnerUid()` sees `netd`'s UID on DNS flows rather than the calling app's UID.
9. Under `always_on_vpn_lockdown=1`, closing the TUN fd or calling `Builder.addDisallowedApplication()` causes Android to drop all traffic for the phone or excluded apps, while `VpnService.protect(fd)` remains permitted for the VPN process. Therefore, under lockdown the TUN interface stays up continuously, and `standby_vpn`, `pause`, and per-app `direct` bypass execute as in-process passthrough (`lwIP` -> `protect(fd)` + `android_setsocknetwork()`).

## 5. Architecture

Single APK, single foreground service (`AwgVpnService`, FGS type `specialUse`, subtype `vpn`), plus Quick Settings `TileService`. Process layout:

```
        apps -> netd resolver -> tun (10.255.0.2/30, dns 10.255.0.1)
                                    |
                     lwIP netstack (terminates TCP/UDP/ICMP flows)
                        |                         |
              DNS flow (53/853)          non-DNS flow
                        |                         |
                 resolver core                policy decision (13 steps, uid)
             (libunbound event API)               |
                        |                  +------+------+
                 filter matcher            |             |
           (AdGuard DnsLibs C++)       VPN path      direct path (incl. standby/pause)
                        |             awg/xray      protect(fd) + android_setsocknetwork
                        |             UDP/TCP sock
                        +-----------------+--------------+
                                          |
                                underlying network
```

### 5.1 Implementation language and build

The datapath and core are native C++20 under the NDK (`arm64-v8a` only). Kotlin is kept strictly for platform-only surfaces (`VpnService`, pure AOSP `LocationManager`, `AndroidKeyStore`, notifications, `TileService`, `SharedPreferences` UI, and debug broadcast receiver). Zero Google Play Services (`com.google.android.gms:*`), Firebase, Crashlytics, or third-party analytics/telemetry SDKs are permitted in the app. The JNI surface is a single narrow facade (`awgcore`), versioned, with zero Java objects crossing per packet.

Rules:

- Root `android/CMakeLists.txt` + `app/` `externalNativeBuild`, `arm64-v8a` only, `ANDROID_STL=c++_static`, `-std=c++20 -O2 -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fno-exceptions -fno-rtti`, `-Wl,--gc-sections -Wl,-z,relro -Wl,-z,now -Wl,-z,max-page-size=16384`.
- `-flto` and CFI (`-fsanitize=cfi` with `-fno-sanitize=cfi-icall` on C/Go vendor boundaries) apply to native C++ targets only, never across the Go `c-archive` boundary.
- Debug/ASan device builds add `-fsanitize=address,undefined` and package `wrap.sh` (`ASAN_OPTIONS=allow_user_segv_handler=1:detect_leaks=0`) when the Go archive is linked, or use HWASan (`-fsanitize=hwaddress`); every parser also has a host-side libFuzzer target.
- Third-party code is vendored by pinned version, SHA-256, and patch in `vendor/MANIFEST`: `lwIP` 2.x, `libunbound` (built with `--enable-event-api --with-libevent=... --without-pythonmodule --without-pyunbound --disable-flto` plus pinned `outside_network.c` direct-protect patch), `OpenSSL 3` (3.5 LTS), `libevent`, `libsodium`, `AdguardTeam/DnsLibs` (C++ filter engine: `dnsfilter/` only, own CMake target, closure `NativeLibsCommon`, `ldns`, `klib`, `magic_enum`, `pcre2`, `fmt`; ADR 0002 amendment), `amneziawg-go/v3`, `libagw` (GPL-3.0, by-name exception) (and `GoogleTest` + `RapidCheck` for host tests). Tarballs are fetched and sha256-verified into `$AWG_VENDOR_CACHE` by `tools/vendor_manifest.py`; git holds only `MANIFEST` and patches.
- All packet paths use fixed-size pools and bounded queues; no allocation per packet, no unbounded lists, every length field bounds-checked.
- No `std::thread` in the datapath; one `libevent` epoll loop plus a bounded worker set.
- Build outputs are reproducible: `SOURCE_DATE_EPOCH`, no timestamps in the APK payload, `ndk-stack`-ready unstripped `libawgcore.so` kept per release.

### 5.2 Unified Go archive (ADR 0002)

Per `ADR 0002`, linking two Go `c-archive`s into one `.so` fails (`duplicate symbol _crosscall2`), and `AdGuardHome/internal/filtering` is not importable. Therefore:

- DNS filtering runs in native C++ via `AdguardTeam/DnsLibs` (zero Go runtime for filtering).
- All Go-dependent features (`amneziawg-go/v3` Option A, `libagw` Gateway transport, and Phase 2 `amnezia-libxray`) are compiled from ONE Go main module (`app/go/awgbridge`) with `CGO_ENABLED=1 GOOS=android GOARCH=arm64 -buildmode=c-archive` into a SINGLE `.a` linked into `libawgcore.so`.
- Option B (C++ Noise-IK + `libsodium` port of `Jc/Jmin/Jmax`, `S1..S4`, ranged `H1..H4`, `HeaderProtectionKey`, `I1..I5`, `ContentPaddingAddition`, `RandomTrailers`, `DisableCookies`, ranged timers, MTU/MSS) remains the native target. It replaces Option A only when it passes upstream handshake vectors, a mixed session against a stock AWG peer, and the roaming/MTU regression set.
- Rules for the single Go archive: every exported C entry point wraps `recover()`, `runtime/debug.SetMemoryLimit(24 << 20)` caps the Go heap, `GOGC=50`, and no Go object ever crosses into Kotlin.

### 5.3 Components

- `awgdev`: one active instance behind `Iface` (`read`, `write`, `up`, `down`, `stats`), wrapping Option A/B (plus Phase 2 Xray/`hop2`). Uses `protect()`ed WAN sockets and pre-connect `send_payload` knock execution.
- `netstack` (`lwIP` with `NO_SYS=1`, custom netif glue): terminates TCP/UDP/ICMP flows; MTU from profile (default 1280), TCP MSS clamped to `policy.conf` `mss_clamp` (default 1240; 1160 for 2-hop); no second tun fd.
- `resolver` (`libunbound` `--enable-event-api` in-process): front listener on `10.255.0.1:53` (UDP+TCP) and `:853`; `ub_ctx_create_event` + `ub_resolve_event` only (no blocking, no worker pthread); callback receives raw DNS wire packets for both AdGuard filtering and learning hooks.
- `policy` (own C++): compiles `policyd` configs into domain suffix trie + interval sets, answers `decide(ip, port, proto, uid)` across all 13 precedence steps.
- `filter` (C++ `AdguardTeam/DnsLibs`): compiles list set once off the packet path; evaluates allowlist -> engine (`$important`, `$dnsrewrite`, `$denyallow`, CNAME uncloaking) -> learning hooks.
- `bootstrap`, `horizon`, `feed`, `gateway`: C++ domain modules (with `gateway` optionally calling `libagw` inside the Go archive for S3 censorship-bypass transport).
- `geo` (Kotlin): pure AOSP mock-location provider overlay using `LocationManager` (`gps`, `network`, `fused`); owns place presets, GPX/KML routes, and deterministic drift generator.
- `consistency` (Kotlin / C++ core): validates exit country vs coordinates vs system timezone vs locale and gates activation (`enforce` / `warn` / `off`).
- `ctrl` (Kotlin): debug-only broadcast interface (`status`, `audit`, `explain`, `ru-refresh`, `pause`, `geo`, `sub-status`, `sub-refresh`, `sub-switch`, `sub-revoke`).

### 5.4 Resolver embedding (`libunbound`): feasibility, socket isolation, and budget

Why `libunbound` is used: DNSSEC validation with managed trust anchor, `tls-upstream` DoT, `forward-zone`, `serve-expired`, `prefetch`, `qname-minimisation`, `harden-*`, EDNS 1232, and `ub_ctx_create_event` integration into our `libevent` loop.

Three engineering caveats are resolved in design:

1. **Socket isolation (`protect(fd)` + tunnel routing):**
   - `libunbound` exposes no built-in socket-protect callback, and `ConnectivityManager.bindProcessToNetwork()` CANNOT be used because it forces all `libunbound` sockets onto the physical WAN, breaking tunnel-routed DoT and tunnel-internal RFC1918 DNS.
   - Direct contexts (`bootstrap`, trusted `horizon` LAN DNS) use a pinned patch in `libunbound` (`services/outside_network.c`) invoking a per-`ub_ctx` fd callback that calls `VpnService.protect(fd)` + `android_setsocknetwork(underlyingNet, fd)`.
   - Tunnel-bound contexts (`root` DoT, tunnel-internal RFC1918 DNS, `split-dns` over tunnel) NEVER call `protect(fd)` and do NOT re-enter kernel `tun0`; instead, `outside_network.c` or a local in-process loopback relay (`127.0.0.1:<ephemeral_port>`) pipes upstream TCP/UDP/TLS connections directly through `lwIP`/`awgdev` inside the AWG tunnel.
2. **Memory & PSS budget (`T24`):**
   - Max 4 `ub_ctx` contexts (`root`, `split-dns`, `horizon-lan`, optional scratch). To stay within budget, `root` uses `msg-cache-size 4m`, `rrset-cache-size 8m`, while secondary contexts (`split-dns`, `horizon-lan`) are capped at `msg-cache-size 256k`, `rrset-cache-size 512k` (total Unbound cache <= 14 MB, dropping `root` to `2m/4m` on floor devices if PSS approaches limit).
   - Calibrated `dumpsys meminfo` steady PSS gate (`T24`): **`<= 65 MB` PSS** while the Go archive (Option A) is active (`Go SetMemoryLimit=24 MiB` + ART + `DnsLibs` + `libunbound` + `OpenSSL 3` + `lwIP`), and **`<= 40 MB` PSS** once pure native (Option B).
3. **TLS Pinning & DNSSEC guards:**
   - Profile DoT pinning uses a per-profile PEM bundle wired to `tls-cert-bundle` + `tls-auth-name`. Without a bundle, fallback to Android system CA store is reported explicitly as `pinning=system` in `status`.
   - `root.key` ships in assets, is copied to `filesDir` `0600`, and is maintained by `libunbound` and refreshed by the feed worker. If RTC is off NTP by >5 min and 20% `SERVFAIL` occurs over 10 s, degrade to `iterator` and report `dnssec=degraded` in `status`.

M1 acceptance gate: APK growth <= 6.5 MB (covering `libunbound` + `OpenSSL 3` + `libevent` + `DnsLibs`), PSS within `T24` budget, p95 resolve latency on LAN <= +15 ms vs bare DoT client, `dnssec-failed.org` -> `SERVFAIL`, `cloudflare.com` resolves, and 200 queries against pinned `tests/support/dot-stub` produce zero SAN errors.

### 5.5 Module boundaries and layout

Canonical tree layout:
- Native C++ modules live under `android/core/<module>/` with root `android/CMakeLists.txt` (used by both the host test loop and `app/` Gradle `externalNativeBuild`).
- Kotlin, JNI, and the single Go archive live under `android/app/`.
- Never pass large configs, filter lists, or CIDR tables across Binder/Intent (>512 KB transaction limit); write atomically to app-private `filesDir` (`0700` dirs, `0600` files) and pass paths/IDs only.

Four layers, dependencies point one way only:

```
L3 orchestration   service state machine, ctrl, status/audit assembly
L2 domain          policy, horizon, feed, consistency, bootstrap, gateway
L1 adapters        awgdev, netstack, resolver, filter, geo (JNI side)
L0 platform        jni facade, Android, libc/NDK wrappers
```

Rules:

1. `L(n)` may link `L(n-1)` and below; never sideways into another `L1`/`L2` module, and never upwards.
2. Cross-cutting needs use pure interface port headers in `core/include/awgcore/ports/` (`IDecider`, `IResolver`, `IPacketSink`, `IProtoSink`, `IClock`, `IRng`, `IFeedSource`, `IGeoSource`, `IStatusSink`, `IProtectFd`), passed once at init - no globals, no singletons.
3. One CMake static library target per module, `target_link_libraries` carrying the rule, `-Wl,--no-undefined` on final link.
4. Public headers live strictly under `core/<module>/include/<module>/`; `src/` is private; headers MUST NOT `#include` `vendor/` paths directly (pimpl/opaque handles only in headers).
5. Size budget per module: 2.5k lines, split by role when exceeded (`policy/{trie,sets,decide}`, `resolver/{forward,guards,learn}`).
6. Test doubles live in `tests/host/fakes/`; every module must compile and pass unit tests against fakes alone.
7. `tools/layers.py` enforces both the CMake `target_link_libraries` graph and the `#include` / `vendor/` rules (T30).

Storage: app-private `filesDir` (`0700`/`0600`) for config/state/feed; direct `AndroidKeyStore` (`AES/GCM/NoPadding`, TEE with best-effort StrongBox fallback - NOT deprecated `androidx.security:security-crypto` `EncryptedFile`) for all secrets; `SharedPreferences` only for UI choices.

### 5.6 AMOLED interface

The [owner-approved board](docs/awg-suite-amoled-v1.png) is normative for
all five Android screens ([ADR 0003](docs/decisions/0003-amoled-ui.md)).
Match it in full, including the logo, Russian labels, line icons, spacing,
type hierarchy, chart shapes for the sample data and selected states.
Use Android string resources for the exact ru-RU copy visible below.

![AWG Suite AMOLED - Home, Servers, Routing, Protection, Settings](docs/awg-suite-amoled-v1.png)

#### Shared layout

- Read left to right as five separate portrait screens. The presentation
  gutters, rounded device mask, clock, battery and gesture bar are outside
  the app. Respect actual system insets. Keep system bar backgrounds black.
- Reference geometry measured on the board, in pixels relative to each
  screen, is a scaling guide. Each panel is about 375 x 790. Use roughly
  14 side insets, title top at 50, first content at 102, rows 54 high,
  gaps 4 and corner radii 13. The navigation divider is at y=690.
  Preserve the open black space below short lists. Scroll content above
  fixed navigation on smaller displays or at larger font scales.
- Use pure black (#000000), graphite rows (near #141517), white primary
  and light gray secondary text, mint (#47F7BE) and pale lavender as
  shown. Keep the subtle gradients and glows localized. No wallpaper
  tint. Use Roboto-style sans serif, bold left-aligned page titles,
  medium row labels, smaller secondary lines and compact navigation text.
- Five equal bottom targets always show both icon and label in the same
  order: Home (house), Servers (globe), Routes (opposing arrows),
  Protection (shield), Settings (gear). Match the shorter navigation
  label and longer Routing heading in the image. Only the current tab
  has mint ink and a dark mint rounded rectangular background covering
  both icon and label. Preserve each tab's selection and scroll position.
- Switches use a mint track with a black thumb on the right when on,
  gray with a light thumb on the left when off. Provide accessible names,
  roles, checked states and at least 48 dp touch targets. Do not rely on
  color alone. Honor disabled animations with a static frame.

#### Screen contracts (left to right)

1. **Home.** Mint angular A mark and white AWG Suite wordmark above a
   large centered circular power control (about 44% of panel width).
   White power glyph, bright rim and fine animated contour waves fading
   into black. Match the connected frame shown. Below it center the
   status and elapsed time (HH:MM:SS). The server row opens Servers and
   shows a circular flag, country, city, latency and chevron. Show live
   download on the left (mint down arrow) and upload on the right
   (lavender up arrow), then two matching thin traces with soft area
   fills on one timeline. No axes on this chart.
   The power button requests connect/disconnect. Bind status text,
   button and contours to actual service state: mint when connected,
   amber when connecting or reconnecting, red on error, gray when
   disconnected. Keep the layout stable across transitions.
2. **Servers.** Search field with magnifier, then the three-way All,
   Favorites and My profiles selector with solid mint active segment.
   Match the eight visible sample rows and order in the reference
   fixture. Each row has a flag, bold country, smaller city, lavender
   latency and trailing outlined favorite star. The active server has
   a mint outline, dark green fill and mint check in place of the star.
   Keep favorite and active states independent. Search and filter the
   full available list. Confirm a switch through the service before
   updating Home or the check mark (section 8.6).
3. **Routing.** Draw the phone branching into two curved paths with
   labeled pills: mint upper VPN path to a checked shield and lavender
   lower direct path to a globe. Follow with Applications, Domains and
   IP addresses in that order, each with a leading outline icon,
   lavender rule count and chevron opening its editor. Below a separate
   Home network heading place the house icon and automatic bypass
   switch. Bind to sections 6.4 and 7 without changing policy precedence.
4. **Protection.** Center the mint checked shield, today's blocked label
   and large mint count. Draw a mint hourly bar chart with rounded tops,
   left value axis and three-hour time labels. Below it place DNS
   filtering, ad blocking and Kill Switch toggles in order, then a
   separate DNS log row with chevron. Respect section 9.3 even for chart
   data. Never persist DNS history to reconstruct the graph.
5. **Settings.** Lead with the dark emerald gradient Amnezia Premium
   card, key outline, used/total device quota and chevron. Follow with
   Protocol (AWG 3.1), Autostart and Fake GPS, then Theme (AMOLED)
   and Language (Russian), then Diagnostics and About. Preserve group
   gaps. Autostart and Fake GPS use switches, other rows open details
   with chevrons and lavender values where shown.

#### Visual acceptance

- Use deterministic test data matching the image, including Amsterdam
  at 34 ms, 01:24:36, 84/12 Mbit/s, rule counts 12/28/6, 1248 blocked
  and 3 of 7 devices. Freeze clock and motion in the test fixture.
  Production uses live state. Examples do not set user preferences,
  enable services or authorize permissions. Never simulate successful
  connections or substitute fixture data for missing values.
- For each implemented screen capture a ru-RU AMOLED screenshot at the
  reference proportions. Compare side by side and by overlay against
  its original panel, aligning content insets and excluding system UI.
  Reject changed copy, missing or reordered controls, different artwork,
  palette, alignment or selected states. Allow rasterization differences.
  Keep the comparison with review evidence. Test all five tab transitions,
  the four connection colors with matching text, reduced motion and large
  text without clipping. Verify controls against service state separately.

## 6. DNS subsystem

### 6.1 Capture and advertisement

`Builder.addAddress("10.255.0.2", 30)`, `Builder.addDnsServer("10.255.0.1")`, `Builder.addRoute("0.0.0.0", 0)`. TUN IP and DNS IP are intentionally distinct so `netd` queries enter `tun0` instead of short-circuiting to kernel `local` (`lo`). IPv6 is left completely unconfigured on the VPN builder (no v6 address, route, or DNS; no `allowFamily` call needed), blocking IPv6 natively at the OS layer while VPN is active. All `:53`/`:853` traffic reaching the tun is handled locally; nothing reaches the physical network resolver while VPN is active (except trusted horizon LAN DNS).

### 6.2 Upstreams

- **Root zone (`.`)**: DoT via `libunbound` `tls-upstream`, authenticated by pinned cert bundle (or explicit `pinning=system`), using `root_dot_upstreams` from `policy.conf` **routed through the AWG tunnel** via the loopback bridge when `tunnel_active=true`. DoH/DoQ upstreams are unsupported in MVP (`doh://` rejected at config load).
- **Tunnel-internal resolvers**: when the profile provides RFC1918 / CGNAT `100.64.0.0/10` / ULA DNS servers (excluding any trusted `horizon.local_dns_servers` IPs per `select_internal_tunnel_dns`), they replace the root forwarder while the tunnel is up.
- **Split-DNS (`split-dns.conf`)**: uses `policyd` grammar - ONE global `upstreams <1..8 servers>` line (defaulting to Yandex DoT `77.88.8.8@853#common.dot.dns.yandex.net 77.88.8.1@853#common.dot.dns.yandex.net` when domains exist and upstreams omitted) plus domain entries, rejecting the 14 `FORBIDDEN_SPLIT_ZONES` (`ru`, `su`, `xn--p1ai`, `com.ru`, etc.) and single-label names.
- **Plaintext downgrade (`dot_enabled=false`)**: applies to `split-dns`, `horizon-local`, and `wan_dot_upstreams`; root `.` keeps DoT by default (matching `unbound_mgr.py`), unless explicitly configured otherwise via tunnel-internal DNS or home-gateway root fallback.

### 6.3 Bootstrap

Before the tun routes traffic, `bootstrap` resolves peer endpoints and `send_payload` endpoints (NOT IP-literal `root_dot_upstreams` / `bootstrap_dns`) over `protect()`ed + `android_setsocknetwork()` sockets on the underlying network:
1. Default bootstrap DoT servers: `("1.1.1.1", "9.9.9.9")` on TCP `:853` (TLS >= 1.2), with profile `bootstrap_dns` prepended.
2. Resolution order: DoT `A` -> DoT `AAAA` (unless `disable_ipv6=true`) -> optional OS `getaddrinfo` fallback ONLY if `!block_wan_plaintext_dns` -> persistent cold-start cache `state/endpoint-dns-cache.json` (`0600`).
3. Failed bootstrap aborts activation cleanly instead of starting a dead tunnel.

### 6.4 Split-horizon and horizon standby

- Trusted horizon (`horizons.d/*.conf`): `subnets` (alias `subnet`), `gateway`, `tls_host`, `tls_port`, `tls_server_name`, `spki_sha256` (supports multiple space/comma pins in 64-hex or `sha256//base64`), `local_zone`, `local_dns_servers` (alias `local_dns`, optional `@port#sni`), `standby_vpn`.
- Probe runs on every network change over `protect()`ed socket on the underlying primary default-route interface (`CERT_NONE`, SPKI-only verification, 3.0 s timeout). A match without a valid SPKI pin is never trusted.
- **Trusted:** `local_zone` is forwarded to `local_dns_servers` with `domain-insecure: "<zone>."` and `private-domain: "<zone>."` (plus `block_aaaa` when `disable_ipv6=true`).
- **Not trusted (or unused horizon zones):** all configured horizon zones except active trusted zone - and ALWAYS `"lan"` unless active trusted `local_zone == "lan"` with non-empty `local_dns_servers` - are sealed with `always_nxdomain`.
- **Standby (`standby_vpn`):** decouples `trusted` from `standby_home_gateway`. Standby activates ONLY when `auto_home_horizon=true` (in `policy.conf` or profile) AND `standby_vpn=true` AND matched on the primary uplink. Under lockdown, TUN remains open in in-process direct passthrough mode while kill switch is released.
- **Home-gateway root fallback:** when untunneled on a trusted primary `.lan` gateway and a parallel DoT `:853` probe (1.0 s) fails, root `.` falls back to `root_fallback_gateway` and runs a 60 s recheck (`HOME_DOT_RECHECK_INTERVAL = 60.0`) until DoT recovers.

### 6.5 Leak guards and cache lifecycle

- Reject (TCP RST / ICMP port-unreachable) any non-exempt flow to `:53` or `:853`.
- Reject TCP/UDP `:443` to every IP/CIDR in `doh-endpoints` (validator rejects overlaps with `CLOUDFLARE_IPV4_NETWORKS`).
- Firefox DoH canary: `local-zone: "use-application-dns.net." always_nxdomain`.
- `AAAA` suppression: `do-ip6: no` plus `local-zone: "." block_aaaa` (short negative TTL) while `disable_ipv6=true`.
- ECS stripped, `cache-min-ttl 60`, `cache-max-ttl 86400`, `cache-max-negative-ttl 300`, `serve-expired-ttl 86400`.
- **Cache flush on path transition:** flush Unbound negative cache and infra cache (`flush_negative` + `flush_infra all`) on every tunnel up/down, standby transition, and underlying network switch so stale failure records do not blackhole connectivity.

### 6.6 Learning hooks

For every DNS reply (fresh or cached, via `ub_resolve_event` wire packet):
- Evaluate `SuffixTrie` (`vpn_domains` > `direct_domains` > static `ru_tld` `{"ru", "su", "xn--p1ai"}`; longest suffix wins; exact tie `vpn > direct > ru_tld`).
- Clamp TTL per `awg_dns_nft.py`: `MIN_RELATIVE_TTL = 60` s, `MAX_RELATIVE_TTL = 86400` s (`3600` s is fallback default when RR TTL is absent), `MAX_RU_TLD_TTL = 900` s.
- Address filtering:
  - `direct`/`vpn` (`_is_routable_domain_ip`): skips unspecified, loopback, link-local, multicast, `255.255.255.255`; RFC1918 private IPs ARE allowed.
  - `ru_tld` (`_is_public_ru_tld_ipv4`): IPv4-only, strictly global unicast, skips 15 `CLOUDFLARE_SHARED_CDN_V4` CIDRs, AND skips IPs already covered by `ru_bypass` or `vpn_override` intervals.
- **Kill-switch sync guard:** if learning/set-insertion fails while `kill_switch=true`, answer `SERVFAIL` rather than returning an unrouted IP.

## 7. Policy engine

### 7.1 Configuration files (compatible with `policyd` v1.0.19)

```
files/policy.conf            policyd keys (default_mode, kill_switch, auto_home_horizon,
                             ru_bypass_enabled, ru_tld_bypass, dot_enabled,
                             block_wan_plaintext_dns, disable_ipv6, enforce_local_dns,
                             block_client_doh, mss_clamp=1240, root_dot_upstreams, ...)
                             + Android keys: trusted_ssids, mtu=1280, always_on_required,
                             fake_gps, tether_mode
files/direct-exceptions.conf [direct|vpn|default] <domain|ipv4-cidr>
files/split-dns.conf         single global upstreams + domain list (FORBIDDEN_SPLIT_ZONES checked)
files/app-split.conf         <direct|vpn> <android.package.name> (L4 flows only)
files/doh-endpoints          resolver IPv4/CIDR list (Cloudflare overlap rejected)
files/horizons.d/*.conf      horizon profiles
files/fake-gps.conf          location overlay switch + consistency policy
files/geo-places.json        place presets (lat, lon, altitude, accuracy, label, country)
state/ru_bypass.table        pure base RU prefixes, one CIDR per line (/8..32)
state/vpn_override.table     derived from direct-exceptions, never hand-edited
state/ru_bypass.table.bak    previous base table
state/endpoint-dns-cache.json  0600 cold-start bootstrap cache
state/geo-active.json        current overlay target, written before apply
```

Note: `app-split.conf` uses Android package names for L4 flows (unlike Linux cgroup v2 paths on laptop) and `policy.conf` uses `kill_switch` (not a new `fail_closed` key).

### 7.2 Decision order (1:1 precedence with `nm-amneziawg` `output_mark`)

1. non-IP / loopback / link-local / multicast / `255.255.255.255` -> `local` (`loopback_or_link_local`)
2. trusted horizon LAN resolver on `:53`/`:853` -> `direct` (`horizon_lan_dns`)
3. own protected sockets & WAN DoT `:853` (non-root `split-dns` upstreams; gateway bypass sockets) -> `direct` (`own_upstream_dot`)
4. tunnel DNS (`tunnel-internal` RFC1918/CGNAT/ULA + `root_dot_upstreams` when `tunnel_active=true`) -> `vpn` (`tunnel_internal_dns`)
5. `local_subnets_v4` (active when `bypass_lan` or `!tunnel_active`) -> `direct` (`local_subnets_v4`)
6. per-app L4 rule (`app-split.conf`, resolved via `getConnectionOwnerUid`) -> configured direction (`app_split`)
7. `vpn_domains_v4` hit -> `vpn` (`vpn_domains_v4`)
8. `direct_domains_v4` hit -> `direct` (`direct_domains_v4`)
9. `vpn_override_v4` CIDR hit -> `vpn` (`vpn_override_v4`)
10. profile `split_routes` hit (`profile_split_v4`; explicit `vpn <cidr>` under `default_mode=vpn` promotes to step 9) -> derived direction (`profile_split_v4`)
11. `ru_bypass_v4` CIDR hit (IPDeny base prefixes when `ru_bypass`, plus manual `direct` CIDRs in ALL modes) -> `direct` (`ru_bypass_v4`)
12. `ru_tld_domains_v4` hit (active only when `ru_bypass && ru_tld_bypass`) -> `direct` (`ru_tld_domains_v4`)
13. default from effective `split_mode` / `default_mode` (`policy`, `all`/`full`, `bypass-lan`, `exclude`/`ru-bypass`, `include`/`direct`, plus all `_SPLIT_MODE_ALIASES`; if `default_mode=vpn` and `!tunnel_active && !kill_switch`, fail-open to `direct`) -> `default_mode_vpn` / `default_mode_direct`.

Steps 7-10 and manual `direct` CIDRs in step 11 apply across ALL `split_mode` values.

### 7.3 RU bypass data

Fetched from `https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone` (allowlist `{"www.ipdeny.com", "ipdeny.com"}`). Validation gates: HTTPS scheme, host in allowlist, no userinfo/port/whitespace, TLS verified, redirects HTTPS+allowlist only, body <= 16 MiB, strict IPv4 CIDR `/8..32`, zero invalid lines, `>= 1000` prefixes in **both** pure base table AND merged table (`merge_ru_and_exceptions`, ordered last-wins CIDR carving). Atomic publish (`write tmp` + `fsync` + `rename`), `.bak` rotation, `--expected-sha256` concurrency guard on rollback. Refresh via `WorkManager` every 24 h (1 h flex), skipped on trusted horizon standby.

### 7.4 Per-app L4 split

`QUERY_ALL_PACKAGES` resolves package names in `app-split.conf` to UIDs at config compile time (uninstalled package = warning). When `VpnService.isLockdownEnabled()` is false, `addDisallowedApplication()` may also be used for `direct` apps; when `isLockdownEnabled()` is true, `addDisallowedApplication()` is NEVER used and per-app `direct`/`vpn` runs inside `lwIP` using `ConnectivityManager.getConnectionOwnerUid()` + `protect(fd)` + `android_setsocknetwork()`.

## 8. Data plane, AWG 3.1 contract, and health

- Non-DNS VPN flow: `lwIP` -> `awgdev` -> tunnel; MTU 1280, TCP MSS clamped to `policy.conf` `mss_clamp` (default 1240; 1160 for 2-hop), ICMP echo passed.
- Non-DNS direct flow: `lwIP` dials a socket marked with `VpnService.protect(fd)` and `android_setsocknetwork(underlyingNetHandle, fd)` (NEVER `bindProcessToNetwork()`).
- Full WG + AWG 1.0/1.5/2.0/3.1 contract:
  - Parameters: `jc`, `jmin`, `jmax`, `s1..s4`, ranged `Uint32Range` `h1..h4` (non-overlapping against `{1,2,3,4}`), CPS `i1..i5` (8192 B decoded aggregate / 32768 B raw cap; tag set reconciled across `<b>`, `<t>`, `<c>`, `<r>`, `<rc>`, `<rd>`, `<d>`, `<ds>`, `<dz>`), `header_protection_key`, ranged `content_padding_addition`, ranged `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`, `random_trailers`, `disable_cookies`, `peer_allowed_ips`, ranged `peer_persistent_keepalive`, `peer_advanced_security`, `psk`.
  - Validation guards (from `awg_profile.cpp` & HomeGW `writers/vpn.py`):
    - Reject `PreUp`, `PostUp`, `PreDown`, `PostDown`, `SaveConfig`; strict ASCII digits; reject NUL/non-UTF-8; 1 MiB `.conf` / 4 MiB JSON cap.
    - When `header_protection_key` is set, enforce EVERY `S1..S4 >= 12` (12-byte ChaCha20-IETF nonce).
    - Reject (or refuse without explicit override) the AWG 3.1 packet-loss combo (`random_trailers=on && any(S1..S4 > 0) && any(H1..H4 is range)`).
- Pre-handshake `send_payload` knock steps (`endpoint`, `udp`/`tcp`, `timeout_ms` 1..30000, `<r N>`/`<b 0xHEX>` <= 8192 B, optional `expected_response`) execute over `protect()`ed WAN sockets before AWG initiation.
- Cascade relay (`cascade_endpoint:cascade_port`) overrides primary peer endpoint when configured.
- **Doze-aware handshake watchdog & zero-keepalive kick:**
  - Profiles with `PersistentKeepalive=0` receive a temporary `1 s` kick until handshake completes; 15 s initial handshake timeout distinguishes route/Tx failure vs peer drop vs obfuscation/key mismatch.
  - Periodic watchdog (`reject_after_time.hi + 30 s`, `unanswered_tx_ticks >= 2`) checks `CLOCK_BOOTTIME - CLOCK_MONOTONIC >= 5 s` suspend delta so Android Doze sleep does not trigger false disconnects.
  - Underlay roaming grace window (`VPN_SETTLE_AFTER_SWITCH = 45 s`) absorbs re-handshake latency across Wi-Fi <-> LTE transitions.
  - Honest 6-state VPN path classifier (`in_path`, `bypassed`, `disabled_by_operator`, `rolled_back`, `down`, `unknown`) separating operator intent from transient errors, plus RU carrier allowlist ("white-list") detector (`77.88.8.8` + TCP/443 fallback probe) so `status` reports carrier allowlist blocking distinctly from tunnel failure.

### 8.5 Tethering

`tether_mode` (`off` | `dns` | `full`):
- `dns` (no root, primary mode on non-root phones like `V Max Play`): hotspot hands out the device as DNS resolver, so tethered clients hit our AdGuard `DnsLibs` filter and split-horizon DNS via `netd`, while forwarded data leaves by the carrier NIC (`tether=degraded`; if `enableBpfOffload=true` as on MT6878, `tether=offload-risk`).
- `full` (optional root-only tier): root helper discovers active tethered interfaces (`ip -j addr` / `dumpsys tethering` -- NEVER hidden `ConnectivityManager.getTetheredIfaces()` or SELinux-blocked `getifaddrs()`), applies mark/table rules + NAT + MSS clamp, verifies software forwarding path, and checks leftover rules at activation. On locked non-root devices, `T20` returns `NA`.
- Lockdown interaction: under `always_on_vpn_lockdown=1`, `dns` mode tethered clients keep internet while TUN stays up and lose internet only if `kill_switch` drops upstream; `status` reports both flags explicitly.

### 8.6 Amnezia Premium & Gateway subscription subsystem (`M2b`)

- **Gateway config bootstrap:** JSON / ADB-provisioned config (`gateway_endpoint`, `public_key_pem`, `s3_primary_endpoints`, `s3_fallback_endpoints`, optional sandbox flag) stored in `filesDir`; never commit production secrets to Git.
- **Wire crypto & censorship-bypass transport (`libagw`):**
  - Request envelope: random 32 B `aes_key`, 32 B `aes_iv` (first 16 B used in AES-256-CBC + PKCS#7), 8 B `aes_salt`, key object encrypted with Gateway RSA PKCS#1 v1.5, JSON payload encrypted with AES-256-CBC, `X-Client-Request-ID`.
  - S3 failover: tries cached `working_proxy`, then direct, then S3 primary/RU-fallback buckets (`endpoints-<service>-<country>` unpadded base64url + `endpoints.json`), decrypting with `SHA-512(publicKeyPEM)` hex `[0:64]`/`[64:96]`, probing `<proxy>/lmbd-health` (1 s), respecting `shouldBypassProxy` (no failover on HTTP 402/408/409/422/501 or known API 404 strings).
  - `OnBeforeRequest(host)` invokes `protect(fd)` + `android_setsocknetwork()` so Gateway/S3/proxy checks work even when tunnel is down or under kill switch.
  - Persisted `ExportState`/`ImportState` proxy cache stored via `AndroidKeyStore` AES-GCM; bypass hostnames/IPs redacted from logs.
- **API lifecycle:**
  - `v1/services` -> country/protocol catalog (50+ regions).
  - `v1/account_info` -> `active_device_count` / `max_device_count` (7-slot quota), subscription expiry.
  - `v1/config` -> local X25519 keygen via `libsodium`, template substitution (`${WIREGUARD_CLIENT_PRIVATE_KEY}`, `${PRIMARY_DNS}`, `${SECONDARY_DNS}`), full handling of HTTP `402` (Captcha PNG/SVG dialog), `429` (`Retry-After`), `422` (SubscriptionExpired), `501` (client update required).
  - `v1/revoke_config` -> frees active key slot(s) before wiping cached profile.
  - `v1/native_config` -> raw config export.
  - **Auto-rotation (`is_key_expiring_soon`):** transparently rekeys 3600 s before `public_key.expires_at`.
  - **Country switch -> Fake GPS sync:** changing `server_country_code` looks up matching country preset in `geo-places.json` and runs consistency verification before applying.

## 9. Filtering

### 9.1 Engine (`AdguardTeam/DnsLibs` C++)

- Primary engine is `AdguardTeam/DnsLibs` compiled natively in C++20: full ABP grammar, `$important`, `$dnstype`, `$dnsrewrite`, `$denyallow`, `$badfilter`, `@@` allowlist exceptions, `/etc/hosts` and domain lists, plus post-resolution **CNAME uncloaking** and response-IP blocking.
- Evaluation order: manual allowlist -> `DnsLibs` engine (`$important` short-circuit) -> learning hooks (blocked answers never enter IP sets or positive cache).
- Shipped list bundle: AdGuard DNS filter, AdGuard Russian filter, AdGuard Mobile Ads (filter 11), Hagezi Pro, curated HomeGW RU mobile-app telemetry list (`adblock-extra` including `mytracker.mail.ru`, Yandex AppMetrica, `ads.rustore.ru`, `ads.vk.ru`, plus `@@||gator.volces.com^`), and manual allowlist.
- Feed safety guards (replacing static upstream `sha256` assumptions for live lists): fetched over tunnel (or verified CDN), per-list size cap (4 MiB compressed, 400k rules total), HomeGW feed-drop guard (`SOURCES_OK >= min(previous_ok, sources_total)`), 50% shrink guard vs live compiled count, persisted `adblock-status.json`, and blocked-vs-control live `dns_probe`. Runtime block verdict: `0.0.0.0` (TTL 60), avoiding `NXDOMAIN` so apps do not fail over to fallback resolvers.

### 9.2 Fallback matcher

Retained only if `DnsLibs` ever exceeds memory/APK gates: own suffix-trie + hashed exact table over `||domain^`, `|domain^`, `@@`, `$important`, `$dnstype` with versioned binary blob (`magic`, `version`, `rule_count`, `sha256`).

### 9.3 Volatile DNS query log, L4 per-app firewall, and Phase 2 HTTPS filtering (`M9`)

- **RAM-only DNS query log:** bounded in-memory ring buffer only (zero user DNS/browsing history written to flash by default; wiped on service stop; secrets/host overrides never logged), with 1-tap allowlist/blocklist rule creation in UI.
- **Per-app L4 anti-tracking firewall:** rules (`allow` | `block` | `direct` | `vpn`, with separate Wi-Fi and cellular toggles) enforced inside `lwIP` via `ConnectivityManager.getConnectionOwnerUid()`, allowing complete network isolation of OEM, carrier, or third-party tracker apps without root.
- **Phase 2 (`M9`) HTTPS/cosmetic filtering:** opt-in local HTTPS MITM proxy using a per-device generated CA installed via Android user-cert store / ADB (`filesDir` `0600`, deleted on uninstall), enabled strictly per selected app (e.g., browsers) with automatic bypass for certificate-pinned and banking apps.

## 10. Test-driven discipline

TDD is mandatory: a failing test exists and its failure trace is recorded before implementation.

### 10.1 Split of the loop

- Fast host loop (`x86_64` on `dev-host` / `build-host` `android-builder` nspawn dispatched from `ci-host`, GoogleTest + RapidCheck): policy engine, parsers, codecs, feed validator, `libagw` envelope/failover state machine, geo maths, consistency matrix, horizon state machine, guard decisions.
- Device loop (USB/Wi-Fi ADB under `tests/adb/lock.sh` against `<DEVICE_SERIAL>`): `VpnService`, `lockdown`, pure AOSP `LocationManager` mock providers, `DnsLibs`/Unbound integration, tethering, Doze, reboot.
- Local DoT/DoH/S3/Gateway stubs live in `tests/support/`.

### 10.2 Determinism

Clock, PRNG, network, and socket protection are injected port interfaces (`IClock`, `IRng`, `IProtectFd`). No sleep synchronization; event waits use hard timeouts.

### 10.3 Gates per change

- Coverage: >= 85% line and >= 75% branch via `llvm-cov` on `policy`, `resolver` front, `feed`, `horizon`, `gateway`, `geo`, `consistency`.
- Mutation: `mull` >= 70% killed mutants on `policy` and `feed`.
- Fuzzing: libFuzzer targets with repo corpora for DNS wire, `.conf`/`.vpn`/`vpn://` codec, RU feed/filter lists, `gateway` JSON envelope; 30 min nightly on `build-host`.
- Performance & JNI contract tests: `T24`/`T25`/throughput assertions and signature-pinned JNI ABI tests.

### 10.4 Order inside a milestone

Guards and parity vectors come first, features second. Milestone exit requires `GATE_STRICT=1 tools/gate.sh full` green and ASan/HWASan green.

## 11. Parity with the two references

### 11.1 Shared vs scoped vectors

`tests/parity/vectors/*.json`, generated offline in `/var/tmp/parity-<ticket>/` from `networkmanager-amneziawg` (`policyd`/`audit.py`/`awg_dns_nft.py`) and `homegw-public` (offline Python oracle over `homegw_ui.vpn_policy` + `writers.dns`).

Each vector carries `"references": ["laptop", "gateway"]` (`shared`) or `["laptop"]` (`laptop-only`, for horizons, `split_mode != ru-bypass`, `app-split`, `ru_tld`, DoT `split-dns.conf`), and uses the canonical rule enum from section 7.2. Known reference disagreements (e.g. `default <sub-cidr>` carving vs FIB LPM, subdomains under static `drill`, duplicate exception ordering) are marked `quarantine: true` with an explicit reason.

### 11.2 Gate

The C++ policy engine and app must reproduce 100% of non-quarantined vectors (`T29`). Coverage floor: every canonical rule from 7.2 in >= 20 vectors, >= 200 domain/`ru_tld`/CDN-exclusion cases, and >= 50 horizon cases (checking `state.horizon` / `state.trusted_horizon`). Reference SHAs and vector bundle SHA-256 are pinned in `sync.lock.json` and kept synchronized across Home Forge repos (`.forgejo/workflows/sync.yml`).

## 12. Location overlay (Fake GPS)

Purpose: position agrees with the exit country without leaking real coordinates through secondary providers (`gps`, `network`, or `fused`).

### 12.1 Privilege model

Uses the Android mock-location app slot: `appops set --user <uid> dev.awg.suite android:mock_location allow` + `ACCESS_FINE_LOCATION`. Multi-user note: on devices with work/secondary profiles (like `u[0, 10]` on `V Max Play`), `MOCK_LOCATION` applies per Android user.

### 12.2 Providers (pure AOSP anti-leak multi-provider sync)

- Simultaneously registers `LocationManager.addTestProvider(String, ProviderProperties)` (API 31+) for ALL THREE AOSP providers: `gps`, `network`, and `fused`, using pure Android SDK APIs with zero Google Play Services dependencies (avoiding real-GPS/network leaks observed on single-provider tools). `removeTestProvider()` runs on stop.
- Delivered `Location` objects carry non-zero horizontal accuracy (`5..15 m`), preset altitude, speed, bearing, `elapsedRealtimeNanos`, and `Location.setExtras(Bundle)` with `satellites=6..9`, `meanCn0`, `maxCn0`.
- Does NOT call deprecated/no-op `setTestProviderStatus()` and does NOT claim `Location.setMock(false)` hides mock status from `isMock()` (AOSP overwrites `isMock()` to `true`).
- Cadence: 1 Hz moving, 0.2 Hz stationary while foreground service runs.

### 12.3 Drift and routes

Bounded random walk inside `jitter_radius` (default 25 m), speed 0..1.4 m/s, 20..60 s pauses, persisted PRNG seed for test replay, saved favorite places (`geo-places.json`), and coordinate picker. GPX/KML route playback (polyline interpolation at configured speed, derived `speed`/`bearing`, orthogonal jitter) completes `DuckGPS` parity in `M7`.

### 12.4 Binding and lifecycle

Profile `place_id` (or Premium `server_country_code` lookup) applies after tunnel up, removed on stop; trusted horizon standby applies `home_place_id` (or disables overlay if unset); `fake_gps=false` leaves providers untouched.

### 12.5 Consistency matrix

`fake-gps.conf` keys: `mode` (`enforce` | `warn` | `off`), `jitter_radius`, `update_hz`, `home_place_id`, `allow_mock_visible`. Checks coordinate country vs exit country, longitude vs system timezone offset (<= 2 h solar delta), and configured locale. System TZ/locale changes run via ADB harness (section 16).

### 12.6 Validation

`geo-places.json`: `id`, `label`, `lat` (-90..90), `lon` (-180..180), `altitude`, `accuracy` (1..2000 m), `country` (ISO-3166 alpha-2), optional `timezone`/`locale`. Per-entry validation preserves valid entries.

## 13. Lifecycle

- Activation: `VpnService.prepare()` -> bootstrap -> build tun (`10.255.0.2/30`, dns `10.255.0.1`) -> pre-connect `send_payload` -> start AWG (+ handshake watchdog) -> compile policy -> start resolver -> start `geo`. Failure rolls back cleanly (fail-closed if `kill_switch=true`).
- Network change: `NetworkCallback` updates underlying net handle, re-protects direct sockets, runs `flush_negative` + `flush_infra all`, re-resolves hostname endpoints only if changed, re-probes horizon within 45 s settle window, `audit`.
- VoLTE/IMS safety: `NOT_VPN` IMS/IWLAN interfaces remain untouched by the VPN builder and direct bypass uses the validated internet uplink handle.
- Screen off / Doze: FGS (`specialUse`) + battery optimization whitelist + `BOOTTIME - MONOTONIC` watchdog guard.
- Reboot: `BOOT_COMPLETED` restarts if `always_on_required=true`.
- Lockdown & pause: under `always_on_vpn_lockdown=1`, TUN stays open; `pause` (default 300 s TTL) switches `netstack` to in-process direct passthrough and restores VPN routing at expiry.
- Private DNS: `private_dns_mode` must be `off`; `hostname` refuses activation rather than leaking.

## 14. Security, zero-telemetry privacy, and profile codecs

- **Zero spying / zero proprietary SDKs:** Gradle builds strictly forbid `com.google.android.gms:*`, Firebase, Crashlytics, Analytics, Sentry, OneSignal, or any advertising/telemetry SDK (enforced by CI/review).
- **Zero persistent activity history:** DNS query logs stay strictly in a bounded RAM ring buffer and are never written to flash by default; no browsing history, session metrics, or analytics leave the device.
- **Secrets:** `private_key`, `preshared_key`, `header_protection_key`, `api_key`, cached Premium configs, and `libagw` proxy failover state are encrypted using direct `AndroidKeyStore` (`AES/GCM/NoPadding`, `setUnlockedDeviceRequired(false)`, `setIsStrongBoxBacked(true)` with transparent fallback to TEE on `StrongBoxUnavailableException`). Zero deprecated `androidx.security:security-crypto`.
- Secrets never appear in `Intent` extras or logcat; `ctrl` responses mask keys and redact proxy bypass endpoints.
- Permissions: `0700` dirs, `0600` key/cache files; bounded parsers (1 MiB `.conf`, 4 MiB JSON/inflate cap, depth 64, trie node cap).
- **Network egress allowlist:** RU feed (`ipdeny.com`), AdGuard/HomeGW filter lists (over tunnel), configured DNS upstreams, Amnezia Gateway / S3 / failover proxies (strictly when a Gateway subscription is configured), and strictly opt-in/manual LAN-only update check against `https://mirror.example/android/awg-suite/latest.json` while `horizon == trusted` (SPKI-pinned). Zero background phone-home.
- **Profile codecs:** `.conf` (rejecting `PreUp`/`PostUp`/`PreDown`/`PostDown`/`SaveConfig`), `vpn://` v1 & v2 (`0x000000FF` + Qt `qCompress` 4-byte BE length + `Z_STREAM_END` exact length check), `.vpn` (`config_version=2` Gateway + nested `last_config` + `${PRIMARY_DNS}`/`${SECONDARY_DNS}` substitution with INI-injection rejection), `.backup` multi-server archives, and QR camera/image import.

## 15. Debug/ADB interface

Receiver `dev.awg.suite.ctrl` (`android:exported="true"` in `DEBUG_BUILD` only) prints one JSON line under tag `AWGCTRL` (`status`, `audit`, `explain --es target ...`, `ru-refresh`, `pause --ei ttl 300`, `geo`, `sub-status`, `sub-refresh`, `sub-switch --es country CC`, `sub-revoke`).

Schemas match `policyd` cleanly:
- `status` reports operational state (`tunnel_active`, `vpn_path_state` 6-value enum, `split_mode`, `profile_name`, `horizon`, `counts`, `pinning`, `dnssec`, `tether`, `carrier_ru_allowlist`).
- `audit` reports verification state (`healthy`, `checks`, `warnings`, `errors`, resolver stats, trust-anchor writability).
- `explain` returns matched canonical rule name from section 7.2, direction, and resolved DNS path.

## 16. Acceptance tests (ADB harness & machine gates)

Provisioning (`tests/adb/provision.sh` via `tests/adb/lock.sh`):

```
adb install -r app-debug.apk
adb shell pm grant dev.awg.suite android.permission.POST_NOTIFICATIONS
adb shell pm grant dev.awg.suite android.permission.ACCESS_FINE_LOCATION
adb shell appops set --user 0 dev.awg.suite android:mock_location allow
adb shell settings put global private_dns_mode off
adb shell settings put global wifi_scan_always_enabled 0
adb shell settings put global ble_scan_always_enabled 0
adb shell dumpsys deviceidle whitelist +dev.awg.suite
adb shell settings put secure always_on_vpn_app dev.awg.suite
adb shell settings put secure always_on_vpn_lockdown 1
```

Assertions (`tests/adb/t{N}.sh`, exit 0 pass / 1 fail / 2 NA):

| ID | Check | Pass criterion |
|----|-------|----------------|
| T1 | `explain google.com` after connect | `vpn`, rule `vpn_domains_v4` |
| T2 | `explain <ip of ozon.ru>` | `direct`, rule `ru_bypass_v4` |
| T3 | resolver echo (`edns`) | resolver IP belongs to configured DoT upstream |
| T4 | DoH endpoint `:443` guard | TCP/UDP `:443` to `doh-endpoints` rejected |
| T5 | AAAA for `google.com` | empty answer |
| T6 | global v6 addresses on tunnel | 0 |
| T7 | UDP/53 to `8.8.8.8` from an app | refused |
| T8 | `audit` | `healthy`, 0 errors, no drift |
| T9 | `ru-refresh` | `ok`, sha recorded, base & merged count >= 1000 |
| T10 | horizon untrusted -> `lan` zone | `NXDOMAIN` |
| T11 | horizon trusted + `auto_home_horizon` + `standby_vpn` | `tunnel_active=false` (in-process direct under lockdown), internet up |
| T12 | endpoint UDP socket | packets leave protected, tunnel never loops |
| T13 | `pause` then `resume` | direct passthrough active under lockdown, then VPN restored |
| T14 | mock app op + `dumpsys location` | `gps`, `network`, and `fused` all reflect mock target, 0 real coords |
| T15 | app-visible position | inside `jitter_radius` of target, countries agree |
| T16 | overlay stop | real GNSS resumes, no test provider left |
| T17 | consistency `enforce` with mismatched TZ | activation refused with reason |
| T18 | `geo set` while roaming | overlay re-applied across all 3 providers, no gap > 2 s |
| T19 | tethered client DNS (`dns` mode) | client resolves through `DnsLibs` + split-horizon |
| T20 | tethered client public IP (`full` mode) | equals exit IP (`NA` on non-root locked devices) |
| T21 | lockdown + tether | matches documented `dns`/`full` matrix |
| T22 | `tether_mode=off` with AP active | clients go direct, `status` says so |
| T23 | ASan (`wrap.sh`) / HWASan build, full suite | zero UAF/overflow reports |
| T24 | `dumpsys meminfo` PSS steady | <= 65 MB Option A (single Go archive), <= 40 MB Option B (native) |
| T25 | `simpleperf` 10 min idle + 2 min load | <= 4% CPU idle, no > 12% p95 spike |
| T26 | `dnssec-failed.org` / `cloudflare.com` | `SERVFAIL` / resolves |
| T27 | pinned resolver, 200 queries | zero SAN failures |
| T28 | APK delta over resolver/filter-less build | <= 6.5 MB (`libunbound` + `OpenSSL 3` + `libevent` + `DnsLibs`) |
| T29 | parity vectors from both references | 100% of non-quarantined verdicts reproduced |
| T30 | `tools/layers.py` + lone-link of every module | zero layer/CMake/`vendor/` violations, builds against fakes |
| T31 | single Go archive + 16 KB ELF alignment | 0 duplicate Go symbols; `readelf -l` LOAD align >= 16384 |
| T32 | codec & AWG 3.1 validation | `vpn://` v1+v2, zip-bomb cap, `S1..S4>=12`, AWG 3.1 hazard rejected |
| T33 | pre-handshake `send_payload` | UDP + TCP knock + `expected_response` via protected socket |
| T34 | Gateway offline stub (`libagw`/API) | RSA+AES, S3 failover, 402 Captcha, 429/422, auto-rekey, revoke |
| T35 | Premium country switch -> Fake GPS | preset switches to exit country & passes consistency |
| T36 | Doze-aware handshake watchdog | simulated `BOOTTIME` jump survives; dead peer tears down fail-closed |

## 17. Milestones & synchronous CI/CD

Milestones start with failing tests merged and exit with `GATE_STRICT=1 tools/gate.sh full` green:

- **M0 harness:** `vendor/MANIFEST`, host test runner (`dev-host` + `build-host` `android-builder` nspawn dispatched from `ci-host`), libFuzzer targets, NDK/Gradle skeleton (`DnsLibs` + single Go `c-archive`, 16 KB align), `TileService`, `AndroidKeyStore`, `ctrl` `status`, `provision.sh`, `sync.lock.json` + Home Forge CI.
- **M1 DNS:** `netstack` + `libunbound --enable-event-api` + `outside_network.c` protect patch + loopback bridge + pinning + bootstrap + guards `T3-T7`, `T26-T28`, `T24` budget gate.
- **M2 tunnel & codec:** `awgdev` (AWG 3.1 + `send_payload` + Cascade + Doze watchdog) + `amnezia_codec` + `tunbridge`, `T12`, `T31-T33`, `T36`; Option B conformance if attempted.
- **M2b Amnezia Premium:** Gateway bootstrap, `libagw` S3 failover, subscription API (`v1/*`, 402 Captcha, rekey, revoke), country switch -> Fake GPS sync (`T34`, `T35`). Apply section 5.6 from the first UI ticket, including M2b-004.
- **M3 policy:** `T29` vectors first (shared vs laptop-only, HomeGW Python oracle), file parsers, suffix trie + interval sets, 13-step `decide()`, `T1-T2`.
- **M4 horizon + feed:** `T9-T11`.
- **M5 filtering:** C++ `AdguardTeam/DnsLibs`, CNAME uncloaking, `$dnsrewrite`/`$denyallow`, `adblock-extra`, feed-drop & 50%-shrink guards, volatile RAM-only DNS query log with 1-tap allow/block.
- **M6 tethering:** `dns` tier (`T19`, `T21`, `T22`), optional `full` root helper (`T20`).
- **M7 hardening:** lockdown passthrough kill switch & `pause`, L4 per-app anti-tracking firewall (`allow`/`block`/`direct`/`vpn`), reboot, Doze, pure AOSP 3-provider Fake GPS + favorite places + GPX/KML routes (`T14-T18`), full `T1-T36` green.
- **M8 Phase 2 transports:** `amnezia-libxray` VLESS + Reality inside the unified Go archive behind `Iface` (`vless://`, `ss://`, `trojan://`, Xray JSON, HTTPS subscription URL import); 2-hop Double VPN (`hop1` + `hop2`).
- **M9 Phase 2 HTTPS & cosmetic filtering:** opt-in local HTTPS MITM proxy with per-device generated user CA (`filesDir` `0600`), per-app opt-in scope, and automatic banking/pinned-app bypass.

Synchronous release pipeline: pushes to `networkmanager-amneziawg` or `homegw-public` dispatch `awg-suite/.forgejo/workflows/sync.yml` on `ci-host`, verify `sync.lock.json` + `T29` vectors, run isolated builds on `build-host` (`android-builder`), sign release APKs inside Btrfs RAID1 `release-signer`, publish to `https://mirror.example/android/awg-suite/`, and verify device sync via `tools/adb_sync.py`.

## 18. Risks and open questions

1. **AWG Option B port risk:** mitigated by shipping Option A inside the single Go archive until Option B passes all protocol conformance gates.
2. **Memory safety:** libFuzzer corpora + ASan (`wrap.sh`)/HWASan (`T23`) cover native code and parsers.
3. **VoLTE/IMS compatibility:** `NOT_VPN` IMS networks (`ccmni2`/`ccmni3`) must remain untouched; test voice/SMS over VoLTE during tunnel active.
4. **Captive portals:** relax guards temporarily only during active OS captive portal validation.
5. **OEM background kills:** document Doze/battery-saver settings for MTK/DOOGEE alongside `specialUse` FGS.
6. **Non-root tethering:** `enableBpfOffload=true` forces `tether_mode=dns` (`offload-risk`), reported honestly in `status`.
7. **Vendor CVE cadence:** monthly `android-awg-vendor-check.timer` on `ci-host` polls upstream releases/advisories (`OpenSSL 3`, `libunbound`, `DnsLibs`, `lwIP`, `libevent`, `libsodium`, `amneziawg-go`, `libagw`).
8. **License reconciliation:** `libagw` is GPL-3.0 while `amneziawg-go` is MIT and `OpenSSL 3`/`DnsLibs` are Apache-2.0 (GPL-3.0 compatible); private side-loaded builds are fine, and any public binary distribution makes the APK GPL-3.0 unless `libagw` is ported out (ADR 0002 amendment).
9. **Non-root Fake GPS limits:** `isMock()` stays `true`, raw `GnssStatus` callbacks and `CellInfo` cannot be forged without root, and secondary OS users (`u10`) are isolated from `u0`.
10. **CPS `<c>` vs `<d>/<ds>/<dz>` divergence:** reconcile `networkmanager-amneziawg` (`<c>`) vs `awg-go/v3` (`<d>/<ds>/<dz>`) before locking M2-003 CPS validator rules.

## 19. Implementability by a code model

The question is not whether a model agrees to the scope - nothing here is license-blocked for a private side-loaded build - but which parts it can carry unattended and which degrade. This section makes the answer structural instead of hopeful.

### 19.1 What a model does well, and where it must be fenced

Automatable with tests as the contract: config parsers, trie and interval sets, the feed validator, the decision function against vectors, geo maths and the consistency matrix, ctrl commands, ADB scripts, list worker plumbing, doc and vector generation, mechanical ports of existing Python and Go logic.

Needs a fence plus empirical verification: the AWG handshake port, `lwIP` netif glue, `libunbound` `outside_network.c` protect hook and loopback bridge, JNI and `VpnService` lifecycle under `always_on_vpn_lockdown=1`, tether routing, TLS pinning, DNSSEC semantics, MTU black holes, performance tuning. A model writes these plausibly and wrongly; only the device and the vectors decide.

Hard rules that remove the usual failure modes:

1. Vendored code is never regenerated. If a library is on `vendor/MANIFEST` (`lwIP`, `libunbound`, `OpenSSL 3`, `libevent`, `libsodium`, `DnsLibs`, `amneziawg-go/v3`, `libagw`), the model integrates it with pinned versions, hashes, and patches; "let me rewrite it" is a separate ticket.
2. No invented API. Every Android and NDK call used must exist in `docs/api-contracts.md` with the signature copied from the SDK/NDK reference, one line per call, before the code that uses it. Proprietary telemetry/GMS SDKs (`com.google.android.gms:*`, Firebase, analytics) are banned.
3. Crypto is never hand-rolled. X25519, ChaCha20-Poly1305, and Blake2s go strictly through the `libsodium` wrapper; Gateway RSA/AES goes through `OpenSSL 3` or pinned `libagw`; device key wrapping goes strictly through `AndroidKeyStore`.
4. A port declares its origin. `docs/port-ledger.md` maps every ported behaviour to the reference file and function plus the vectors that pin it; an unlisted port is a review reject.
5. No silent scope: a ticket that needs a new dependency stops and records it in `vendor/MANIFEST` rather than pulling one in.

### 19.2 Ticket shape

Work is sliced so one ticket is a reviewable diff, target <= 300 changed lines, always one module, always with its failing test first:

```
id: M3-003
ref: src/policyd/nftables_mgr.py:render_ruleset output_mark, steps 7-8
spec: 7.2 steps 7-8
test: tests/host/policy/no_mark_on_domain_miss.cpp (fails)
done: ctest -R policy green, T29 100%, coverage delta >= 0
```

`done` is machine-checkable and identical for every ticket, which keeps a model from declaring victory early.

### 19.3 Milestone automation level

- Unattended, tests decide: `M0` scaffolding, `M3` policy after vectors exist, `M5` `DnsLibs` filtering integration, `M7` geo maths and L4 firewall rules.
- Attended (device in the loop, human checks results): `M1` resolver and guards, `M2` tunnel and any Option B attempt, `M2b` Amnezia Premium live flow, `M4` horizon, `M6` tethering, `M8`/`M9` Phase 2 transports and HTTPS filtering.
- A milestone with a red ASan/HWASan or a `T29` regression cannot be closed by a model alone; the raw gate run must be attached to `NOTES.md`.

### 19.4 Review gates for model output

Reject without discussion: code whose test was written after the code, a new dependency without a `vendor/MANIFEST` entry, a `TODO` in a guard or crypto path, an API call missing from `docs/api-contracts.md`, any `com.google.android.gms`/Firebase/analytics dependency, a port missing from `docs/port-ledger.md`, a vector changed without an explicit ticket reason, an include that crosses a module boundary or exposes `vendor/` in a header (`5.5`), a `sync.lock.json` mismatch, and any `#ifdef` that disables a guard on a debug build.

### 19.5 Roles, evidence, and stop conditions

The operating contract lives in `AGENTS.md` and is normative. Three roles, never mixed inside one ticket: `implementer`, `verifier`, `reviewer`. The reviewer works from `templates/review-checklist.md` and returns a ticket citing the broken rule, not an opinion.

Evidence is machine output only: `tools/gate.sh` at an explicit stage, pasted raw into `NOTES.md` via `templates/runlog-entry.md`. A ticket is `done` only when `GATE_STRICT=1 tools/gate.sh full` is green with no blocking skips and `T29` is 100%.

Stop and write a blocked verdict, instead of guessing, when the reference is ambiguous, the two references disagree, an API is not in the SDK or in `docs/api-contracts.md`, the device contradicts the spec, the 300-line budget would be exceeded, or the gate is red for a reason outside the ticket.

One device means one lock: `tests/adb/lock.sh` wraps every ADB call in `flock /var/tmp/android-awg-adb.lock`, so two agents cannot interleave on hardware.

Runs are Orchestrator by default: planner and executor in one agent, gate failures bounce control back to the planner. Replan cap is two per ticket; the third failure is `BLOCKED`. The reviewer is a separate agent family so the planner never reviews its own plan (`docs/model-policy.md`).
