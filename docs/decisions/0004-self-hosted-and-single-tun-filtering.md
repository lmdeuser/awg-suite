# 0004 - Self-hosted SSH deployment, single-tun filtering, and 5-screen UI

Status: accepted
Date: 2026-12-20

## Context

`SPEC.md` section 2 originally placed self-hosted SSH VPS deployment under
desktop-only non-goals alongside legacy protocols. However, AWG Suite on Android
manages both Amnezia Premium subscriptions and self-hosted AmneziaWG servers
while keeping DNS filtering, routing policy, and horizon detection active over
a single Android VPN interface (`tun0`). All five AMOLED screens in `SPEC.md`
section 5.6 must also operate against live service and native core state rather
than placeholder stubs.

## Decision

1. Lift the desktop-only non-goal on Self-Hosted AmneziaWG SSH VPS deployment
   and peer management. Legacy OpenVPN, Cloak, IKEv2, MTProxy, Telemt, and
   local SOCKS5 browser proxy remain out of scope.
2. Explicitly separate the two background tunnel provisioning lifecycles:
   - **Amnezia Premium**: Gateway API v2 + S3 failover (`libagw`), 7-device slot
     quota, per-connect/switch/export one-time X25519 keygen, `vpn://` v2
     subscription key import/export, `v1/services`, `v1/account_info`,
     `v1/get_info`, `v1/renewal_link`, `v1/config`, `v1/revoke_config`,
     `v1/native_config`, and `v1/revoke_native_config`.
   - **Self-Hosted**: SSH client (Go `x/crypto/ssh` with `protect()` +
     `android_setsocknetwork`) deploying or attaching `amnezia-awg` /
     `amnezia-awg2` Docker container (including upstream `#3547` CVE-2026-98432
     iptables rule), managing `clientsTable` and `wg0.conf` one-time client
     keys, `wg syncconf`, peer rename, and peer revoke.
3. Single-`VpnService` (`tun0`) architecture: Android allows one active VPN
   interface per user, so `AwgVpnService` owns `tun0` and runs in-process
   AdGuard `DnsLibs` filtering + `libunbound` DoT/tunnel DNS + `core/policy` +
   `core/horizon` over whichever Amnezia tunnel (Premium or Self-Hosted / My
   profile) is active.
4. All 5 AMOLED screens (`SPEC.md` section 5.6: Home, Servers, Routing,
   Protection, Settings) MUST be real working UIs with zero
   `buildPlaceholder(...)` stubs.
5. **Maximum C++20 NDK (`core/*` -> `libawgcore.so`)**: all new domain, crypto,
   codec (`vpn://` v2 key encode/decode & `v1/config` extraction), `DnsLibs`
   filtering + volatile RAM DNS log/24h histogram, policy/interval/trie/
   `LearnEngine`, horizon SPKI probe, feed/list validator, consistency matrix,
   and Self-Hosted `ServerDeployer`/`PeerRegistry` (`clientsTable`/`wg0.conf`
   over a C++ `ISshTransport` port backed by Go `x/crypto/ssh` C-ABI) live in
   native C++20 `core/*` modules (honoring `tools/layers.py` DAG), with Kotlin
   strictly a thin Android OS & pure-SDK View/Canvas shell calling
   `AwgCoreBridge`.
6. **Volatile Native C++ RAM**: DNS query log ring buffer, 24h block counters,
   `LearnEngine`, `DnsLibs` compiled filter rules, and `libunbound` caches live
   100% in native C++ RAM (zero disk persistence of DNS/browsing history on
   `/data`, leveraging 16 GiB device RAM while preserving `T24` gate discipline).

## Consequences

- `AwgVpnService` remains the single owner of `tun0`, avoiding VPN preemption
  between tunnel transport and DNS/ad-filtering.
- Self-hosted SSH sockets bind via `protect()` and `android_setsocknetwork` so
  VPS control traffic bypasses `tun0` cleanly even while a tunnel is active.
- Kotlin stays thin and stateless with respect to protocol, filtering, and
  routing logic, while native C++ RAM absorbs hot logs, rules, and caches with
  zero `/data` DNS history leakage.
