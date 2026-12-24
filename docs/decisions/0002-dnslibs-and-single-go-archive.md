# 0002 - C++ DnsLibs filtering and a single unified Go archive

Status: accepted
Date: 2026-12-15

## Context

`0001-ndk-core-two-go-islands.md` specified compiling two separate Go
`-buildmode=c-archive` libraries (`AdGuard urlfilter` and `amneziawg-go`) and
linking both into the same `.so`.

Empirical verification against the toolchain and `AmneziaVPN/vendor/src/libagw/README.md`
established that this is impossible:
1. Every `-buildmode=c-archive` static library embeds an entire Go runtime, GC,
   scheduler, and cgo symbols (`_crosscall2`, `runtime.*`, `_cgo_panic`).
   Linking two `c-archive` archives into one `.so` fails at link time with
   duplicate symbol errors.
2. Loading two separate `-buildmode=c-shared` `.so` libraries in one process is
   unsupported by Go upstream: two runtimes compete for process-wide signal
   handlers (`SIGSEGV`, `SIGURG`, `SIGABRT`, `sigaltstack`) and double GC/heap
   overhead against the PSS budget.
3. In `AdguardTeam/AdGuardHome`, `internal/filtering` is inside a Go `internal/`
   package and cannot be imported by external Go modules, whereas
   `AdguardTeam/DnsLibs` is AdGuard's official C++ DNS filtering library with an
   Android NDK CMake adapter (`platform/android/dnsproxy/lib`) covering ABP rules,
   `$dnsrewrite`, `$denyallow`, and CNAME uncloaking natively.
4. Amnezia Premium Gateway transport (`libagw`) and Phase 2 Xray (`amnezia-libxray`)
   are also Go upstream.
5. Android 15+ devices enforce 16 KB ELF segment alignment, and Go runtimes
   conflict with default ASan signal handlers and cross-language CFI/LTO.

## Decision

1. DNS ad/tracker filtering is implemented in native C++20 using `AdguardTeam/DnsLibs`
   compiled with the NDK toolchain, eliminating any Go runtime for DNS filtering.
2. All Go-backed subsystems (`amneziawg-go/v3` Option A, `libagw` Gateway transport,
   and Phase 2 `amnezia-libxray`) live inside ONE unified Go main module
   (`app/go/awgbridge`) compiled as a SINGLE `-buildmode=c-archive` exporting one
   C ABI facade over one Go runtime, one GC (`GOGC=50`), and one unified
   `runtime/debug.SetMemoryLimit` budget.
3. Every exported Go C ABI entry point wraps `recover()`, and Go code never calls
   into Kotlin or receives Java objects.
4. When AWG Option B (C++ Noise-IK + libsodium) ships and `libagw` is optionally
   ported to C++/OpenSSL 3, the Go archive can be removed cleanly if Phase 2 Xray
   is not enabled.
5. All NDK shared objects and vendored builds are linked with
   `-Wl,-z,max-page-size=16384`. CFI (`-fsanitize=cfi`) is scoped strictly to
   C++ targets (`-fno-sanitize=cfi-icall` across C/Go boundaries); device ASan runs
   use `wrap.sh` (`ASAN_OPTIONS=allow_user_segv_handler=1:detect_leaks=0`) or
   HWASan (`-fsanitize=hwaddress`).

## Consequences

- Zero Go runtime overhead or GC stalls on DNS packet matching once `DnsLibs` is
  wired, keeping the steady PSS budget achievable (`<= 65 MB` under Option A with
  Go, `<= 40 MB` pure native under Option B).
- Single Go runtime eliminates `_crosscall2` symbol collisions and competing
  signal handlers while keeping `libagw` S3 failover and `amneziawg-go/v3`
  available immediately.
- Private side-loaded builds link GPL-3.0-only `libagw` with MIT `amneziawg-go`
  and Apache-2.0 `OpenSSL 3`/`DnsLibs` (Apache-2.0 is GPL-3.0 compatible). Any
  public binary redistribution makes the APK GPL-3.0 or requires porting
  `libagw` out (decision 4).

## Amendment M0-001 (2026-12-15)

- License facts re-verified: `amneziawg-go` v3.1.20261116 `LICENSE` is MIT (not
  GPL-2.0); `libagw` is GPL-3.0 (GitHub repo metadata; the v1.0.8 tree has no
  LICENSE file). `tools/vendor_manifest.py` allows copyleft only by name
  (`COPYLEFT_ALLOWED`).
- `libagw` pinned to v1.0.8, the version the AmneziaVPN client ships; v1.0.9 is a
  separate bump ticket after T34.
- Only the `DnsLibs` `dnsfilter/` sources are used, built by our own CMake target.
  Upstream `dnsfilter` links all of `dnsproxy` (libuv, ngtcp2, nghttp2/3, OpenSSL
  4 or BoringSSL), which would put a second OpenSSL into `libawgcore.so`. The
  `#include` closure needs only `dns/common`, the `dns/proxy/dnsproxy_events.h`
  header chain, `NativeLibsCommon` `common/`, `ldns`, `klib`, `magic_enum`,
  `tldregistry`, `pcre2`, `fmt`, `libevent` and OpenSSL 3 headers; all are rows
  in `vendor/MANIFEST`. The exact link closure is proven by the M1 build.
- OpenSSL is the 3.5 LTS line.

## Alternatives rejected

- Two Go `c-archive`s in one `.so`: fails to link (`duplicate symbol _crosscall2`).
- Two Go `c-shared` `.so` libraries in one process: unsupported by Go, doubles GC
  RSS, and causes signal-handler contention.
- All-Go core: rejected due to gVisor netstack memory footprint and per-packet GC
  allocation on the datapath.
- Reimplementing AdGuard filtering in custom C++: rejected until/unless `DnsLibs`
  fails a budget gate, to avoid ABP grammar drift.
