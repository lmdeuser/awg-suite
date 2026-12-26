# AWG Suite for Android

**Languages:** English | [Russian](README.ru.md)

**A free, open-source Android VPN app with built-in ad blocking, smart routing, and zero tracking.**

> **Notice:** AWG Suite is an independent open-source project. It is **not** affiliated with, sponsored by, or endorsed by [AmneziaVPN](https://amnezia.org/).
> This GitHub repository is a **public read-only mirror** (Issues, Pull Requests, and Wiki are disabled; see [PUBLIC_SNAPSHOT.md](PUBLIC_SNAPSHOT.md)).

[**Download latest Android APK (Releases)**](https://github.com/lmdeuser/awg-suite/releases/latest) | [Screenshots](#screenshots) | [Quick Start](#quick-start) | [Glossary (Plain English)](#glossary-what-the-terms-mean) | [Security Policy](SECURITY.md) | [Build from Source](#for-developers-reproducible-build)

---

## Why AWG Suite?

Android only allows **one** VPN app to run at a time (an [Android VpnService](https://developer.android.com/reference/android/net/VpnService) platform rule). Normally, that means you have to choose between a VPN client and a local ad blocker.

AWG Suite combines both inside a single lightweight dark ([AMOLED](https://en.wikipedia.org/wiki/AMOLED)) Android app with **no ads, no analytics, and no Google Play Services tracking**:

- **Works with [Amnezia Premium](https://amnezia.org/en/premium) and your own servers ([Self-Hosted](https://en.wikipedia.org/wiki/Self-hosting_(web_services))):**
  - Connects using [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) 1.0-3.1, plus Phase 2 transports (VLESS + Reality, Shadowsocks AEAD, Trojan TLS) and 2-hop chained Double VPN (`hop1` + `hop2`).
  - Browse 50+ countries with search, favorites, and live latency checks (`ms`).
  - Manage your subscription key and device slots, or deploy and manage peers on your own [VPS](https://en.wikipedia.org/wiki/Virtual_private_server) over [SSH](https://en.wikipedia.org/wiki/Secure_Shell).
  - Import keys, `vless://` / `ss://` / `trojan://` / Xray JSON, and HTTPS subscriptions with the built-in camera [QR code](https://en.wikipedia.org/wiki/QR_code) scanner or photo gallery.
- **Built-in Ad & Tracker Blocking (no second app needed):**
  - Powered by [AdGuard DnsLibs](https://github.com/AdguardTeam/DnsLibs) (the same open-source DNS filtering engine used by AdGuard) and [Unbound](https://nlnetlabs.nl/projects/unbound/about/) (a validating [DNS](https://en.wikipedia.org/wiki/Domain_Name_System) resolver supporting [DNSSEC](https://en.wikipedia.org/wiki/Domain_Name_System_Security_Extensions) and encrypted [DNS-over-TLS](https://en.wikipedia.org/wiki/DNS_over_TLS)).
  - Includes a **Kill Switch** (with lockdown-safe pause TTL), L4 per-app Wi-Fi/cellular firewall, optional **opt-in** local HTTPS/cosmetic filtering (per-device `0600` CA, banking/pinned apps always bypassed), and a live DNS query log stored **only in RAM**.
- **Smart Routing (Split Tunneling):**
  - Choose which apps, websites (domains), or IP addresses go through the VPN and which connect directly.
  - Optional **Auto-routing** automatically keeps local banking/shopping apps and domains working directly without overwriting your manual rules.
  - Optional **Trusted Home Network** auto-bypass pauses the VPN tunnel when you are on your verified home network.
- **Privacy Tools & One-Tap Network Check:**
  - **Zero Telemetry:** no analytics, crash reporters, ad SDKs, or proprietary Google libraries.
  - **Fake GPS:** optional mock location synced to your selected VPN country, with timezone and language consistency checks.
  - **Built-in Network & Leak Audit:** test your exit country, DNS / [IPv6](https://en.wikipedia.org/wiki/IPv6) / [DoH](https://en.wikipedia.org/wiki/DNS_over_HTTPS) leaks, ad blocking, and AI service reachability in one tap.

---

## Screenshots

Captured on Android 15 (`arm64-v8a`) with no keys, IP addresses, or personal data.

| Home | Servers | Routing | Protection | Settings |
|---|---|---|---|---|
| ![Home](docs/screenshots/01-home.png) | ![Servers](docs/screenshots/02-servers.png) | ![Routing](docs/screenshots/03-routes.png) | ![Protection](docs/screenshots/04-protection.png) | ![Settings](docs/screenshots/05-settings.png) |

---

## Quick Start

### System Requirements
- **Android 13+ (primary build):** Android 13 or newer (`minSdk 33`, 64-bit `arm64-v8a` with 16 KB page alignment; 4 GB+ RAM recommended).
- **Android 10-12 (separate builds):** dedicated Android 10+ APKs (`minSdk 29`) for 64-bit `arm64-v8a` and 32-bit `armeabi-v7a` devices (tuned for 2-3 GB RAM devices with automatic compact resolver cache and programmatic AMOLED controls that resist OEM Force Dark).
- **Storage & Root:** 300 MB+ free space. Root is **not** required (works on normal locked-bootloader phones).

### Installation Steps
1. **Download the APK** from the [Releases page](https://github.com/lmdeuser/awg-suite/releases/latest) (you can verify the file using the attached `SHA256SUMS.txt`).
2. **Disable any other active VPN app** in the same Android user profile (Android allows only one active VPN at a time).
3. **Turn off [Android Private DNS](https://source.android.com/docs/core/connect/private-dns):** open Android *Settings -> Network & internet -> Private DNS -> Off*. This allows AWG Suite's built-in ad blocker and encrypted DNS resolver to filter queries cleanly (the same recommendation used by AdGuard).
4. **Add a key or server:** open AWG Suite, go to **Servers** (or the top-right menu), and scan your [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) / [Amnezia Premium](https://amnezia.org/en/premium) QR code, paste a key/config, or add your own SSH server.
5. **Tap the big power button** on the Home screen and accept Android's VPN permission prompt.

*(Optional: to use Fake GPS, enable Android Developer Options and choose AWG Suite under "Select mock location app".)*

---

## Glossary: What the Terms Mean

New to VPN and networking terms? Here is what each feature means in plain language:

- **[VPN](https://en.wikipedia.org/wiki/Virtual_private_network) (Virtual Private Network):** Creates an encrypted tunnel between your phone and a remote server so your internet provider and public Wi-Fi cannot see or block your traffic.
- **[WireGuard](https://www.wireguard.com/) & [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go):** WireGuard is a modern, fast VPN protocol. AmneziaWG adds traffic obfuscation on top of WireGuard so networks cannot easily detect and block it.
- **[DNS](https://en.wikipedia.org/wiki/Domain_Name_System) Filtering / Ad Blocking:** Before your phone opens a website or loads an ad, it asks DNS for the server address. AWG Suite blocks ad and tracker addresses at this step before anything downloads.
- **[Split Tunneling](https://en.wikipedia.org/wiki/Split_tunneling) (Smart Routing):** Lets you send some apps or websites through the VPN while letting local apps (like banking or delivery apps) connect directly so they do not break.
- **[Kill Switch](https://en.wikipedia.org/wiki/Internet_kill_switch#VPN_kill_switch):** Automatically blocks internet access if the VPN connection drops unexpectedly, preventing your real IP address from leaking.
- **[Private DNS](https://source.android.com/docs/core/connect/private-dns) / [DoT](https://en.wikipedia.org/wiki/DNS_over_TLS) / [DoH](https://en.wikipedia.org/wiki/DNS_over_HTTPS):** Ways to encrypt DNS lookups. Turning off Android's system Private DNS lets AWG Suite handle encrypted DNS internally together with ad blocking.
- **Zero Telemetry:** The app never phones home with usage stats, device IDs, or crash logs.
- **Self-Hosted [VPS](https://en.wikipedia.org/wiki/Virtual_private_server):** Your own rented virtual server where you install AmneziaWG yourself instead of using a subscription.
- **AMOLED Dark Theme:** Uses pure black (`#000000`) pixels, which turn off completely on OLED/AMOLED phone screens to save battery and reduce eye strain.

---

## Open-Source Components & License

AWG Suite is licensed under the **[GNU General Public License v3.0 only (GPL-3.0-only)](LICENSE)** ([official GNU text](https://www.gnu.org/licenses/gpl-3.0.en.html)).

Core open-source libraries built from pinned, SHA-256 verified source tarballs (see [vendor/MANIFEST](vendor/MANIFEST)):

| Component | Purpose | License |
|---|---|---|
| [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) | AmneziaWG 1.0-3.1 tunnel engine | MIT |
| [libagw](https://github.com/amnezia-vpn/libagw) | Amnezia Gateway API & failover client | GPL-3.0-only |
| [AdGuard DnsLibs](https://github.com/AdguardTeam/DnsLibs) | Native C++ ad & tracker DNS filter engine | Apache-2.0 |
| [Unbound](https://nlnetlabs.nl/projects/unbound/about/) + [OpenSSL](https://www.openssl.org/) + [libevent](https://libevent.org/) | Validating DNSSEC & DNS-over-TLS resolver | BSD-3-Clause / Apache-2.0 |
| [lwIP](https://savannah.nongnu.org/projects/lwip/) | In-process TCP/IP stack for `tun0` | BSD-3-Clause |
| [libsodium](https://doc.libsodium.org/) | Modern cryptography (X25519 / AEAD) | ISC |
| [quirc](https://github.com/dlbeer/quirc) | Offline native QR code decoder | ISC |

---

## For Developers: Reproducible Build

<details>
<summary>Architecture, host tests, and offline Android APK build steps</summary>

### Architecture
- Pure native C++20 core (`core/`) built with the [Android NDK](https://developer.android.com/ndk) into `libawgcore.so`.
- Single unified Go archive (`app/go/awgbridge`) for AmneziaWG, Gateway, and SSH transport ([ADR 0002](docs/decisions/0002-dnslibs-and-single-go-archive.md)).
- Pure Android SDK UI (`app/app/src/main/java/dev/awg/suite/`) with zero Compose, Material, Firebase, or GMS dependencies ([docs/api-contracts.md](docs/api-contracts.md)).
- Full specification and architecture decisions: [SPEC.md](SPEC.md), [docs/decisions/](docs/decisions/), [docs/port-ledger.md](docs/port-ledger.md), [PUBLIC_SNAPSHOT.md](PUBLIC_SNAPSHOT.md).

### Build Requirements
Linux `x86_64` host, Android SDK (`ANDROID_HOME`) + NDK `30.0.16248370`, CMake `4.1+`, Ninja, JDK 21, Gradle `9.6+`, Go `1.27+`, Clang/LLVM, Python `3.11+`.

### Commands
```bash
# 1. Fetch and SHA-256 verify all pinned third-party source archives
export AWG_VENDOR_CACHE="$PWD/.vendor-cache"
export AWG_SCRATCH="/var/tmp"
python3 -B tools/vendor_manifest.py fetch --cache "$AWG_VENDOR_CACHE"

# 2. Run static, layer, zero-telemetry, parity-vector (540 cases), and C++ ASan/UBSan host tests
GATE_STRICT=1 tools/gate.sh host

# 3. Run Android unit tests, zero-telemetry check, and build the primary Android 13+ arm64-v8a release APK (16 KB page aligned)
#    (Optional: pass -PAWG_GATEWAY_CONFIG=/path/to/gateway-config.json to bundle a gateway bootstrap asset at build time,
#     or import gateway-config.json directly in the app UI.)
gradle -p app :app:testDebugUnitTest :app:verifyZeroTelemetry :app:assembleRelease --console=plain

# 4. (Optional) Build separate Android 10+ (minSdk 29) APKs for arm64-v8a or 32-bit armeabi-v7a
gradle -p app -PAWG_MIN_SDK=29 -PAWG_ABIS=arm64-v8a :app:assembleRelease --console=plain
gradle -p app -PAWG_MIN_SDK=29 -PAWG_ABIS=armeabi-v7a :app:assembleRelease --console=plain
```

</details>
