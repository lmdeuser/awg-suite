# Gradle project

Planned modules under `app/`, created in M0-004 (referencing root `../CMakeLists.txt`
and `../core/`):

- `app` - manifest, `AwgVpnService` (`specialUse`), `TileService`, `AndroidKeyStore`
  crypto wrapper, pure AOSP `LocationManager` overlay, ctrl receiver, UI (Kotlin,
  zero `com.google.android.gms` / Firebase / analytics)
- `jni` - the single narrow facade (`awgcore`), versioned, contract-tested
- `go/awgbridge` - ONE unified Go module compiled with `-buildmode=c-archive`
  (`amneziawg-go/v3` Option A + `libagw` + Phase 2 `amnezia-libxray`), invoked from
  root `CMakeLists.txt`; DNS filtering runs in native C++ (`AdguardTeam/DnsLibs`)

Build trees (`*/build`, `.cxx`, `.gradle`) are ignored; nothing writes outside
`android/` and `/var/tmp`.
