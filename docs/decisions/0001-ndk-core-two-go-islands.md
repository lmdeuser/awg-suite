# 0001 - NDK core with exactly two Go islands

Status: superseded by 0002, 2026-12-15.

## Context

The app must replace AdGuard-class filtering, AmneziaWG, a validating resolver and
the policyd split logic in one process behind one tun, non-root, side-loaded. The
datapath is per-packet and must stay allocation-free. AdGuard's filter engine and
the AWG datapath are Go upstream.

## Decision

- Core and datapath are C++ under the NDK (SPEC 5.1).
- Exactly two Go islands, both built with `-buildmode=c-archive` into the same
  `.so`, driven over a C ABI: AdGuard `urlfilter`/`filtering`, and the AWG
  datapath as a shipping option A.
- Porting AWG to C++ (option B) is the target, gated on handshake vectors, a mixed
  session against a stock peer and the roaming/MTU set.

## Consequences

- The ABP grammar surface is AdGuard's by definition and cannot drift.
- Two panic surfaces and two GCs. Mitigated by `recover()` on every exported call,
  `SetMemoryLimit(32 << 20)`, `GOGC=50`, and never calling the filter on the
  packet path outside a 2 ms budget.
- Build needs Go and NDK in the same image; reproducible via pinned tags and
  `SOURCE_DATE_EPOCH`.
- Kotlin stays for platform-only surfaces; the JNI facade stays narrow and pinned
  by contract tests.

## Alternatives rejected

- All-Go core: rejected, gVisor netstack memory profile and the packet path.
- All-C++: rejected for the filter (engine rewrite risk) until such a ticket
  exists.
- Two tun devices: impossible without root, Android has no second VPN.
