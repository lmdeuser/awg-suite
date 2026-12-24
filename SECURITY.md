# Security Policy

**Languages:** English | [Russian](SECURITY.ru.md)

## Supported Versions

Only the latest release on the `main` branch receives security fixes.

| Version | Supported |
|---|---|
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

This GitHub repository is a public read-only mirror (public Issues and Pull
Requests are disabled). Please report security vulnerabilities privately using
GitHub's **Private Vulnerability Reporting** feature on the
[Security tab](https://github.com/lmdeuser/awg-suite/security/advisories/new).

Please include:
- A clear description of the issue and affected component (`core/`, `app/jni/`,
  `app/go/awgbridge/`, or Kotlin UI/service layer).
- Steps to reproduce or a minimal proof of concept.
- Android version, device architecture (`arm64-v8a`), and AWG Suite version.

Please do **not** publish exploit details before a fix is released, and never
include live VPN private keys, subscription tokens, or SSH credentials in a
report.

## Security Architecture

- **Zero Telemetry:** No analytics, advertising SDKs, crash reporters, or
  Google Play Services libraries (`tools/check_zero_telemetry.py` and Gradle
  `:app:verifyZeroTelemetry` enforce this on every build).
- **Cryptography & Key Handling:**
  - All native cryptographic operations go through the pinned [libsodium](https://doc.libsodium.org/)
    wrapper (`core/crypto`), with explicit secret memory wiping (`sodium_memzero`).
  - Stored keys and subscription secrets are encrypted at rest via
    `AndroidKeyStore` (TEE-backed AES-GCM with per-entry AAD).
  - Self-Hosted SSH connections enforce explicit host-key fingerprint pinning
    (`PinnedHostKey`).
- **Memory & Native Hardening:**
  - Native C++20 core (`libawgcore.so`) compiles with `-fstack-protector-strong`,
    `-D_FORTIFY_SOURCE=3`, `-Wl,-z,relro,-Wl,-z,now`, `-fvisibility=hidden`,
    and 16 KB ELF page alignment.
  - Host test gates run under AddressSanitizer + UndefinedBehaviorSanitizer
    (`ASan+UBSan`), plus libFuzzer targets for DNS wire parsing, config codecs,
    filter lists, and Gateway JSON envelopes.
- **Network Leak Protection:**
  - Single-`VpnService` (`tun0`) architecture runs DNS filtering (`DnsLibs` +
    `libunbound` DNSSEC/DoT) inside the active tunnel.
  - Fail-closed IPv6 route suppression (`::/0` unreachable while tunnel is up),
    WAN DoH `:443` / DoT `:853` client leak guards, and optional Kill Switch.
  - DNS query logs exist strictly in volatile RAM and are never persisted to disk.

## Supply Chain & Release Verification

- Every third-party native and Go dependency is pinned by exact version and
  SHA-256 digest in `vendor/MANIFEST` and verified before offline builds.
- Release APKs on the [Releases page](https://github.com/lmdeuser/awg-suite/releases)
  are built directly from the published source tree with `-trimpath` and
  `-ffile-prefix-map` and ship with `SHA256SUMS.txt`.
- Verify any downloaded APK before installing:
  ```bash
  sha256sum -c SHA256SUMS.txt
  ```

## Scope Notes

- **In scope:** tunnel/DNS/IPv6 leak bypasses, memory corruption in C++/JNI/Go,
  key storage or zeroization flaws, SSH host-key verification bypasses, filter
  or policy decision bypasses, QR/config parser crashes or injection.
- **Out of scope:** server-side [AmneziaVPN](https://amnezia.org/) / Amnezia
  Premium infrastructure (report those directly to the Amnezia team), Android
  OS limitations on non-root devices (such as `Location.isMock()` visibility
  under mock location), and third-party adblock list completeness.
