# AWG Suite for Android

**Independent open-source project - not affiliated with, sponsored by, or endorsed by AmneziaVPN.**

> **Public read-only source mirror.** Issues, Pull Requests, and Wiki are disabled on GitHub. See [PUBLIC_SNAPSHOT.md](PUBLIC_SNAPSHOT.md) for the exact scope of this export.

## Overview

AWG Suite is a non-root Android client (Android 13+ / `arm64-v8a`) built on a native C++20 NDK core, a single unified Go `c-archive`, and a pure Android SDK AMOLED interface with zero telemetry or Google Play Services SDKs:

- **AmneziaWG 1.0-3.1 + Amnezia Premium & Self-Hosted:** full Amnezia Premium Gateway integration (50+ countries, live ping, 7-device slot management, HTTP 402 Captcha, automatic key rotation) alongside Self-Hosted SSH VPS deployment and peer management, plus live Camera2 QR code import (including dark-mode inverted QR) and gallery import.
- **Single-`tun0` DNS filtering & ad blocking:** native C++ `AdguardTeam/DnsLibs` + `libunbound` (DNSSEC/DoT) inside the same Android `VpnService`, with volatile RAM-only DNS query log and Kill Switch.
- **Smart split-tunneling:** per-app, domain, and IP routing, RU auto-routing without overwriting manual rules, and trusted home-network auto-bypass.
- **Privacy & built-in network audit:** zero analytics/telemetry SDKs, exit-country-bound Fake GPS overlay with timezone/locale consistency check, and on-demand tunnel, DNS/IPv6/DoH leak, adblock canary, and AI/Claude Code readiness audit.

## Screenshots

*(Captured on Android 15, `arm64-v8a`, without keys, IP addresses, or personal data.)*

| Home | Servers | Routing | Protection | Settings |
|---|---|---|---|---|
| ![Home](docs/screenshots/01-home.png) | ![Servers](docs/screenshots/02-servers.png) | ![Routing](docs/screenshots/03-routes.png) | ![Protection](docs/screenshots/04-protection.png) | ![Settings](docs/screenshots/05-settings.png) |

## Reproducible build

Requirements: Linux x86_64 host, Android SDK (`ANDROID_HOME`) + NDK `30.0.16248370`, CMake `4.3.6`, Ninja, JDK 21, Gradle 9.6+, Go `1.27+`, Clang/LLVM, Python 3.11+.

```bash
export AWG_VENDOR_CACHE="$PWD/.vendor-cache"
export AWG_SCRATCH="/var/tmp"
python3 -B tools/vendor_manifest.py fetch --cache "$AWG_VENDOR_CACHE"

# Host C++20 ASan/UBSan + parity gate
GATE_STRICT=1 tools/gate.sh host

# Android arm64-v8a unit tests, zero-telemetry verification, and release APK
gradle -p app :app:testDebugUnitTest :app:verifyZeroTelemetry :app:assembleRelease --console=plain
```

All third-party native and Go dependencies are pinned by SHA-256 in `vendor/MANIFEST` and built offline from `$AWG_VENDOR_CACHE`.

## License

Licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)** - see [LICENSE](LICENSE). Third-party dependency licenses are listed in `vendor/MANIFEST` (including `libagw` under `GPL-3.0-only`).

---

## Internal architecture & contributor contract

# AWG Suite for Android

The application lives at this standalone repository root (`owner/awg-suite`
on Home Forge). Read `AGENTS.md`, `SPEC.md`, and `BACKLOG.md` before working on
a ticket. Historical commit IDs in early `NOTES.md` entries refer to the
pre-split `android/` subtree before `ADR 0005`.

## Standalone repository and CI

`awg-suite` is fully decoupled from `dell-inspiron-3576` (`ADR 0005`): it owns
its own Home Forge workflows (`.forgejo/workflows/ci.yml` and
`.forgejo/workflows/sync.yml`), self-contained `sync.lock.json` (pinning
upstream `networkmanager-amneziawg` and `homegw` policy parity hashes), and
isolated `/var/tmp/awg-suite-*` scratch paths. Run `tools/gate.sh ci` for
static validation, `tools/gate.sh host` for host C++/unit gates, and
`GATE_STRICT=1 tools/gate.sh full` for the full device + parity gate.

## Layout

```
SPEC.md                 the specification (single source of truth)
BACKLOG.md              milestone and ticket queue, one ticket per reviewable diff
PROMPT.md               copy-paste agent prompts (bootstrap, implementer, verifier, reviewer)
VERSION_CODE            monotonic Android release integer
sync.lock.json          pinned reference SHAs, file hashes, and schema contract version
CMakeLists.txt          root native build (shared by host tests and Gradle externalNativeBuild)
docs/api-contracts.md    Android/NDK calls used, with SDK signatures (zero GMS/telemetry SDKs)
docs/port-ledger.md     every ported behaviour -> reference file:function + vectors
docs/decisions/          ADRs, one file per irreversible choice
docs/model-policy.md     model and reasoning level per role
core/                    native C++20 core modules (L0..L3) and ports in core/include/awgcore/ports/
app/                     Gradle project: app (Kotlin), jni facade, single Go archive (go/awgbridge)
tools/                   host tools: sync_check, layers, api_scan, ledger_check, vectors, gate
tests/host/              fast loop: GoogleTest + RapidCheck + libFuzzer, no device
tests/parity/            shared decision vectors + generators (gate T29)
tests/adb/               device acceptance, one script per T (T1..T36)
tests/support/           local DoT/DoH/S3/Gateway stubs with pinned self-signed certs
vendor/                  pinned third-party sources, SHA256 + patch per entry
```

All paths inside `SPEC.md` are relative to this directory.

## Non-negotiables

- TDD per `SPEC.md` section 10: the failing test exists first, `done` is
  machine-checkable, a red ASan/HWASan or a T29 regression closes nothing.
- NDK-only C++20 core; C++ `AdguardTeam/DnsLibs` for DNS filtering; ONE unified Go
  `-buildmode=c-archive` (`app/go/awgbridge`) linked into `libawgcore.so` (`ADR 0002`).
- Zero spying / zero proprietary telemetry SDKs (`com.google.android.gms:*`,
  Firebase, Crashlytics, analytics banned); DNS query log stays strictly in RAM.
- Vendored sources are integrated, never regenerated (section 19.4).
- No invented API: a call exists in `docs/api-contracts.md` before the code that
  uses it.
- Decision parity with `networkmanager-amneziawg` and `homegw-public` is a gate,
  not a goal (section 11, `sync.lock.json`).
- Modules are layered and enforced by the build (section 5.5, `tools/layers.py`,
  T30): one static target each under `core/`, ports in `core/include/awgcore/ports/`,
  no sideways links, no include into another module's `src/`, no `vendor/` includes
  in public/module headers.

## Start here

1. Read `SPEC.md` sections 1-5 and 10, plus `docs/decisions/0002-dnslibs-and-single-go-archive.md`.
2. `BACKLOG.md` - M0 tickets first. Do not start a later milestone with an open
   M0 ticket.
3. The first real commit is `tests/host` scaffolding and the fuzz targets: the
   fast loop exists before any module.

## Gate

`tools/gate.sh host` before every handoff, `GATE_STRICT=1 tools/gate.sh full`
before a ticket is called done. Steps that are not implemented yet exit 2 and are
reported as skips; under strict mode every skip except `diff-budget` is a failure,
so the loop is honest from the first ticket on. Machine output is the evidence,
never prose.

## Environment

Static CI and multi-repo sync run on `ci-host` via Home Forge
(`.forgejo/workflows/ci.yml`, `.forgejo/workflows/sync.yml`; project rule: no
GitHub Actions). Heavy C++ ASan/fuzz, NDK,
Go, and Gradle builds run on `dev-host` locally or in isolated `android-builder`
nspawn on `build-host` (dispatched from `ci-host`), with APK release signing inside
`release-signer` and publication to `mirror.example`. Device loop
runs over ADB against the dedicated unit (`<DEVICE_SERIAL>`, `SPEC.md` 3).
Host temp files and all CMake, Go, Gradle, and `.cxx` build trees live in `/var/tmp`
(XFS) only, never inside `/home` (Btrfs).
