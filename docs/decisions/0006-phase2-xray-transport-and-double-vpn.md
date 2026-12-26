# 0006 - Compact native Go Phase 2 transports and in-process 2-hop Double VPN

Status: accepted
Date: 2026-12-25

## Context

Phase 2 requires two transport capabilities inside the existing single Go runtime
(`app/go/awgbridge`, ADR 0002) behind the `ITunnelIface` boundary:

1. `M8-001`: VLESS + Reality / TLS, Shadowsocks AEAD, Trojan, Xray JSON outbound,
   and HTTPS subscription URL import (`vless://`, `ss://`, `trojan://`).
2. `M8-002`: 2-hop chained Double VPN (`hop1` + `hop2`, inner MTU
   `max(576, hop1_mtu - 80)`, MSS clamp 1160, dual-key isolation and revocation).

Pulling upstream `xtls/xray-core` / `amnezia-libxray` directly into `awgbridge`
conflicts with three hard repository invariants verified against `vendor/MANIFEST`,
`tools/vendor_manifest.py`, and `tests/adb/t28.sh`:
- `xray-core` is MPL-2.0 with 80+ transitive Go modules that are absent from the
  offline verified tarball cache (`/srv/ssd/Android/vendor-cache`, `GOPROXY=off`).
- Linking full `xray-core` adds ~18-28 MB to `libawgcore.so`, exceeding the
  `T28` APK size delta ceiling (`<= 6.5 MB`, currently `2.42 MB`) and straining
  the `T24` PSS ceiling (`<= 65 MB`).
- `amneziawg-go/v3`, `golang.org/x/crypto` (`curve25519`, `chacha20poly1305`,
  `hkdf`), `golang.org/x/net`, and Go stdlib `crypto/tls` + `crypto/aes` are
  already pinned and hash-verified in `vendor/MANIFEST`.

## Decision

1. Implement strict, zero-extra-dependency Phase 2 URI/Xray JSON/subscription
   parsing and validation in `core/awg` (`phase2_codec.hpp/.cpp`) and Double VPN
   planning/key-isolation logic in `core/awg` (`double_vpn.hpp/.cpp`).
2. Implement compact native Go VLESS v0 (TLS + Reality X25519 session auth),
   Shadowsocks AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), and
   Trojan (TLS) stream transports directly inside `app/go/awgbridge/xray_transport.go`,
   dialing exclusively through the protected `VpnService.protect()` +
   `android_setsocknetwork()` socket dialer.
3. Implement 2-hop chained Double VPN (`app/go/awgbridge/double_vpn.go`) by
   running two `amneziawg-go/v3/device.Device` instances inside the single Go
   runtime: `hop1` uses `ProtectedBind` + `ChanTun(hop1_mtu)`, and `hop2` uses a
   virtual `TunBackedBind` whose encrypted UDP datagrams are encapsulated into
   IPv4/UDP packets fed directly into `hop1`'s `ChanTun` (zero extra OS TUN fd,
   zero extra Go runtime).
4. Every exported C ABI entry point wraps `defer recover()`, enforces bounded
   buffers, and is covered by offline Go loopback tests and host C++ ASan+UBSan
   unit tests.

## Consequences

- Zero new third-party dependencies or MPL-2.0 license changes in `vendor/MANIFEST`;
  `GOPROXY=off` offline builds remain 100% deterministic.
- `T31` (single Go runtime, 16 KB ELF alignment) and `T28` (APK delta <= 6.5 MB)
  remain comfortably green.
- If a future release needs full Xray router/mux/gRPC/gVisor features beyond
  client VLESS/Reality/SS/Trojan + AWG 2-hop, an optional external vendor build
  can still swap behind the exact same `awgbridge_xray_*` C ABI without changing
  C++ or Kotlin layers.

## Alternatives rejected

- Vendoring full `xray-core` + 80 transitive Go modules: breaks offline cache,
  violates `tools/vendor_manifest.py` license allowlist, and busts `T28` APK
  size budget.
- Spawning a separate `xray` subprocess binary: breaks Android 10+ W^X / SELinux
  non-exec `filesDir` rules and doubles RSS with a second Go runtime.
