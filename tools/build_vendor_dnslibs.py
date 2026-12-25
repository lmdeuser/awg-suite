#!/usr/bin/env python3
"""Deterministic, hash-verified offline build for DnsLibs 2.11.2 dnsfilter."""
from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import argparse, fcntl, hashlib, os, shlex, shutil, subprocess, tarfile, tempfile
from pathlib import Path
import vendor_manifest as vm

ROOT = Path(__file__).resolve().parent.parent
SCRATCH_ROOT = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
DEFAULT_STAGE_ROOT = SCRATCH_ROOT / "awg-suite-vendor-dnslibs"
DEFAULT_NDK = Path(os.environ.get("ANDROID_HOME", "/srv/ssd/Android")) / "ndk/30.0.16248370"
PKGS = ("dnslibs", "native-libs-common", "pcre2", "ldns", "fmt", "klib", "magic-enum")
REQUIRED_OUTPUTS = (
    "lib/libpcre2-8.a", "lib/libldns.a", "lib/libtldregistry.a",
    "lib/libag_common.a", "lib/libdnsfilter.a", "include/pcre2.h",
    "include/khash.h", "include/magic_enum/magic_enum.hpp", "include/fmt/format.h",
    "include/tldregistry/tldregistry.h", "include/ldns/ldns.h", "include/common/defs.h",
    "include/dns/common/version.h", "include/dns/common/dns_defs.h",
    "include/dns/proxy/dnsproxy_events.h", "include/dns/dnsfilter/dnsfilter.h",
)
COMPAT_EVENT_UTIL_H = (
    "#pragma once\n#include <arpa/inet.h>\n#include <cerrno>\n#include <cstring>\n"
    "#include <netdb.h>\n#include <netinet/in.h>\n#include <sys/socket.h>\n#include <sys/time.h>\n#include <unistd.h>\n"
    "using evutil_socket_t = int;\nusing ev_socklen_t = socklen_t;\n"
    "inline const char *evutil_inet_ntop(int af, const void *s, char *d, size_t n) { return ::inet_ntop(af, s, d, static_cast<socklen_t>(n)); }\n"
    "inline int evutil_inet_pton(int af, const char *s, void *d) { return ::inet_pton(af, s, d); }\n"
    "inline int evutil_socket_geterror(int) { return errno; }\n"
    "inline const char *evutil_socket_error_to_string(int e) { return std::strerror(e); }\n"
    "inline int evutil_closesocket(int fd) { return ::close(fd); }\n"
)
DNSPROXY_EVENTS_TRIM = (
    '#pragma once\n#include <cstdint>\n#include <optional>\n#include <string>\n#include <vector>\n'
    '#include "common/clock.h"\n#include "common/defs.h"\nnamespace ag::dns {\n'
    "enum DnsBlockingReason { DBR_NONE, DBR_MOZILLA_DOH_DETECTION, DBR_DDR, DBR_IPV6, "
    "DBR_QUERY_MATCHED_BY_RULE, DBR_CNAME_MATCHED_BY_RULE, DBR_IP_MATCHED_BY_RULE, DBR_HTTPS_MATCHED_BY_RULE };\n"
    "struct DnsRequestProcessedEvent {\n"
    "    std::string domain, type;\n"
    "    int64_t start_time = duration_cast<Millis>(SystemClock::now().time_since_epoch()).count();\n"
    "    int32_t elapsed = 0;\n    std::string status, answer, original_answer;\n"
    "    std::optional<int32_t> upstream_id;\n    int32_t bytes_sent = 0, bytes_received = 0;\n"
    "    std::vector<std::string> rules;\n    std::vector<int32_t> filter_list_ids;\n"
    "    bool whitelist = false;\n    std::string error;\n    bool cache_hit = false, dnssec = false;\n"
    "    DnsBlockingReason blocking_reason = DnsBlockingReason::DBR_NONE;\n};\n} // namespace ag::dns\n"
)
LIBS_CMAKE = """cmake_minimum_required(VERSION 3.24)
project(awg_vendor_dnslibs C CXX)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
add_library(ldns STATIC ${LDNS_SRC}/packet.c ${LDNS_SRC}/rr.c ${LDNS_SRC}/parse.c ${LDNS_SRC}/buffer.c
    ${LDNS_SRC}/dname.c ${LDNS_SRC}/util.c ${LDNS_SRC}/dnssec.c ${LDNS_SRC}/dnssec_sign.c ${LDNS_SRC}/dnssec_verify.c
    ${LDNS_SRC}/dnssec_zone.c ${LDNS_SRC}/keys.c ${LDNS_SRC}/error.c ${LDNS_SRC}/host2str.c ${LDNS_SRC}/str2host.c
    ${LDNS_SRC}/compat/b64_ntop.c ${LDNS_SRC}/compat/b64_pton.c ${LDNS_SRC}/rdata.c ${LDNS_SRC}/rbtree.c
    ${LDNS_SRC}/host2wire.c ${LDNS_SRC}/wire2host.c ${LDNS_SRC}/resolver.c ${LDNS_SRC}/rr_functions.c
    ${LDNS_SRC}/net.c ${LDNS_SRC}/sha1.c ${LDNS_SRC}/sha2.c ${LDNS_SRC}/zone.c ${LDNS_SRC}/compat/strlcpy.c)
target_include_directories(ldns PRIVATE "${STAGE_INC}" "${LDNS_SRC}")
target_compile_definitions(ldns PRIVATE HAVE_CONFIG_H=1 RRTYPE_SVCB_HTTPS)
target_compile_options(ldns PRIVATE -Wno-unused-parameter -Wno-sign-compare)
add_library(tldregistry STATIC ${TLD_SRC}/src/tldregistry.cpp ${TLD_SRC}/chromium/net/base/lookup_string_in_fixed_set.cc)
target_include_directories(tldregistry PRIVATE "${STAGE_INC}" "${TLD_SRC}/chromium")
target_compile_options(tldregistry PRIVATE -fno-exceptions -fno-rtti)
add_library(ag_common STATIC ${NLC_COMMON}/base64.cpp ${NLC_COMMON}/cesu8.cpp ${NLC_COMMON}/clock.cpp
    ${NLC_COMMON}/error.cpp ${NLC_COMMON}/file.cpp ${NLC_COMMON}/logger.cpp ${NLC_COMMON}/net_utils.cpp
    ${NLC_COMMON}/regex.cpp ${NLC_COMMON}/socket_address.cpp ${NLC_COMMON}/system_error.cpp
    ${NLC_COMMON}/time_utils.cpp ${NLC_COMMON}/url.cpp ${NLC_COMMON}/utils.cpp)
target_include_directories(ag_common PRIVATE "${COMPAT_INC}" "${STAGE_INC}")
target_compile_definitions(ag_common PRIVATE PCRE2_STATIC=1 PCRE2_CODE_UNIT_WIDTH=8 FMT_EXCEPTIONS=0 FMT_HEADER_ONLY=1)
target_compile_options(ag_common PRIVATE -fno-exceptions -fno-rtti -Wno-format-nonliteral -Wno-unused-parameter -include "${COMPAT_INC}/event2/util.h")
add_library(dnsfilter STATIC ${DNSLIBS_SRC}/dnsfilter/engine.cpp ${DNSLIBS_SRC}/dnsfilter/filter.cpp
    ${DNSLIBS_SRC}/dnsfilter/rule_utils.cpp ${DNSLIBS_SRC}/dnsfilter/dnsrewrite.cpp ${DNSLIBS_SRC}/dnsfilter/denyallow.cpp
    ${DNSLIBS_SRC}/dnsfilter/filtering_log_action.cpp ${DNSLIBS_SRC}/common/sys.cpp ${DNSLIBS_SRC}/common/url_utils.cpp)
target_include_directories(dnsfilter PRIVATE "${STAGE_INC}" "${DNSLIBS_SRC}/dnsfilter")
target_compile_definitions(dnsfilter PRIVATE PCRE2_STATIC=1 PCRE2_CODE_UNIT_WIDTH=8 FMT_EXCEPTIONS=0 FMT_HEADER_ONLY=1)
target_compile_options(dnsfilter PRIVATE -fno-exceptions -fno-rtti -Wno-format-nonliteral -Wno-unused-parameter)
install(TARGETS ldns tldregistry ag_common dnsfilter ARCHIVE DESTINATION lib)
"""


def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> None:
    print("[vendor-dnslibs]", " ".join(shlex.quote(c) for c in cmd), file=sys.stderr, flush=True)
    subprocess.run(cmd, cwd=str(cwd), env=env, check=True, stdout=sys.stderr)


def verify_inputs(cache: Path) -> tuple[dict[str, Path], str, str]:
    entries, errors = vm.check_text(vm.MANIFEST.read_text(encoding="ascii"), ROOT)
    if errors:
        raise RuntimeError("vendor/MANIFEST invalid: " + "; ".join(errors))
    by_name = {e.name: e for e in entries}
    tarballs: dict[str, Path] = {}
    for pkg in PKGS:
        if (entry := by_name.get(pkg)) is None:
            raise RuntimeError(f"missing {pkg} in vendor/MANIFEST")
        tb = cache / entry.filename
        if not tb.is_file():
            raise RuntimeError(f"missing vendor archive: {tb}")
        if (actual := vm.sha256_path(tb)) != entry.sha256:
            raise RuntimeError(f"{pkg}: sha256 {actual} != {entry.sha256}")
        tarballs[pkg] = tb
    return tarballs, by_name["dnslibs"].version, vm.sha256_path(vm.MANIFEST)


def extract_tar(tb: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    root = dst.resolve()
    with tarfile.open(tb, "r:gz") as tf:
        for member in tf.getmembers():
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts or member.issym() or member.islnk() or not (member.isreg() or member.isdir()):
                raise RuntimeError(f"unsafe tar entry: {member.name}")
            target = (root / rel).resolve()
            if target != root and root not in target.parents:
                raise RuntimeError(f"tar path escapes root: {member.name}")
        tf.extractall(root, filter="data")
    dirs = [p for p in root.iterdir() if p.is_dir()]
    if len(dirs) != 1:
        raise RuntimeError(f"expected single top dir in {tb}, got {len(dirs)}")
    return dirs[0]


def stage_ready(stage: Path, key: str) -> bool:
    if stage.is_symlink() or not stage.is_dir() or stage.stat().st_uid != os.getuid():
        return False
    for rel in (".done", *REQUIRED_OUTPUTS):
        if not (item := stage / rel).is_file() or item.resolve() != item or item.stat().st_uid != os.getuid():
            return False
    return (stage / ".done").read_text(encoding="ascii").strip() == key


def stage_headers(ws: Path, srcs: dict[str, Path], dns_ver: str) -> None:
    inc, nlc = ws / "include", srcs["native-libs-common"]
    shutil.copy2(srcs["klib"] / "khash.h", inc / "khash.h")
    shutil.copytree(srcs["magic-enum"] / "include/magic_enum", inc / "magic_enum", dirs_exist_ok=True)
    shutil.copytree(srcs["fmt"] / "include/fmt", inc / "fmt", dirs_exist_ok=True)
    shutil.copytree(nlc / "conan/recipes/tldregistry/include/tldregistry", inc / "tldregistry", dirs_exist_ok=True)
    shutil.copytree(srcs["ldns"] / "ldns", inc / "ldns", ignore=shutil.ignore_patterns("*.in", ".*"), dirs_exist_ok=True)
    shutil.copytree(nlc / "conan/recipes/ldns/compat/ldns", inc / "ldns", dirs_exist_ok=True)
    shutil.copytree(nlc / "common/include/common", inc / "common", dirs_exist_ok=True)
    shutil.copytree(srcs["dnslibs"] / "common/include/dns/common", inc / "dns/common", ignore=shutil.ignore_patterns("*.in", "event_loop.h", "uv_wrapper.h"), dirs_exist_ok=True)
    shutil.copytree(srcs["dnslibs"] / "dnsfilter/include/dns/dnsfilter", inc / "dns/dnsfilter", dirs_exist_ok=True)
    cfg = inc / "ldns/config.h"
    cfg.write_text(cfg.read_text(encoding="utf-8").replace(
        "#ifdef __APPLE__\n#define HAVE_STRLCPY 1\n#endif // __APPLE__",
        "#if defined(__APPLE__) || defined(__ANDROID__) || (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 38)))\n#define HAVE_STRLCPY 1\n#endif",
    ), encoding="utf-8")
    for hdr, old_inc, new_inc in (
        ("common/net_utils.h", "#include <event2/event.h>", "#include <sys/socket.h>\n#include <netinet/in.h>"),
        ("common/socket_address.h", "#include <event2/util.h> // for sockaddr, sockaddr_storage, getaddrinfo, getnameinfo", "#include <netdb.h>\n#include <sys/socket.h>"),
        ("common/time_utils.h", "#include <event2/util.h>", "#include <sys/time.h>"),
        ("common/autofd.h", "#include <event2/util.h>", "#include <unistd.h>"),
    ):
        if (p := inc / hdr).is_file():
            p.write_text(p.read_text(encoding="utf-8").replace(old_inc, new_inc).replace("evutil_socket_t", "int").replace("ev_socklen_t", "socklen_t").replace("evutil_closesocket", "close"), encoding="utf-8")
    (inc / "dns/common/version.h").write_text(f'#pragma once\n#define AG_DNSLIBS_VERSION "{dns_ver}"\n', encoding="ascii")
    (inc / "dns/proxy").mkdir(parents=True, exist_ok=True)
    (inc / "dns/proxy/dnsproxy_events.h").write_text(DNSPROXY_EVENTS_TRIM, encoding="ascii")


def build_stage(stage: Path, key: str, target: str, tarballs: dict[str, Path], dns_ver: str, ndk_arg: str | None, api: int, extra_cflags: str) -> None:
    jobs = str(max(1, int(os.environ.get("AWG_JOBS") or os.environ.get("CMAKE_BUILD_PARALLEL_LEVEL") or min(3, os.cpu_count() or 1))))
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT), prefix="awg-suite-vdnslibs.") as tmp_str:
        tmp, ws = Path(tmp_str), Path(tmp_str) / "stage"
        ws.mkdir(parents=True, exist_ok=True)
        pm = f"-ffile-prefix-map={tmp_str}=/vendor -ffile-prefix-map={tmp.resolve()}=/vendor"
        env = {k: v for k, v in os.environ.items() if not k.startswith("CCACHE")}
        env.update({"TMPDIR": tmp_str, "TEMP": tmp_str, "TMP": tmp_str, "CCACHE_DISABLE": "1", "PYTHONDONTWRITEBYTECODE": "1"})
        srcs = {pkg: extract_tar(tb, tmp / f"src-{pkg}") for pkg, tb in tarballs.items()}
        if target == "host":
            cflags = f"-O2 -fPIC -ffunction-sections -fdata-sections {pm} {extra_cflags}".strip()
            tc = [f"-DCMAKE_C_COMPILER={os.environ.get('CC', 'clang')}", f"-DCMAKE_CXX_COMPILER={os.environ.get('CXX', 'clang++')}", f"-DCMAKE_C_FLAGS={cflags}", f"-DCMAKE_CXX_FLAGS={cflags}"]
        else:
            ndk = next((Path(c).resolve() for c in (ndk_arg, os.environ.get("ANDROID_NDK_ROOT"), os.environ.get("ANDROID_NDK_HOME"), str(DEFAULT_NDK)) if c and Path(c).is_dir()), None)
            if ndk is None:
                raise RuntimeError("Android NDK root not found")
            cmake_abi = "armeabi-v7a" if target == "android-armv7" else "arm64-v8a"
            cflags = f"-O2 -fPIC -ffunction-sections -fdata-sections -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 {pm} {extra_cflags}".strip()
            tc = [f"-DCMAKE_TOOLCHAIN_FILE={ndk / 'build/cmake/android.toolchain.cmake'}", f"-DANDROID_ABI={cmake_abi}", f"-DANDROID_PLATFORM=android-{api}", "-DANDROID_STL=c++_static", f"-DCMAKE_C_FLAGS={cflags}", f"-DCMAKE_CXX_FLAGS={cflags}"]
        pcre_bld = tmp / "bld-pcre2"
        run(["cmake", "-S", str(srcs["pcre2"]), "-B", str(pcre_bld), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_STATIC_LIBS=ON", "-DBUILD_SHARED_LIBS=OFF", "-DPCRE2_BUILD_PCRE2_8=ON", "-DPCRE2_BUILD_PCRE2_16=OFF", "-DPCRE2_BUILD_PCRE2_32=OFF", "-DPCRE2_BUILD_PCRE2GREP=OFF", "-DPCRE2_BUILD_TESTS=OFF", "-DPCRE2_SUPPORT_JIT=OFF", "-DPCRE2_SUPPORT_LIBZ=OFF", "-DPCRE2_SUPPORT_LIBBZ2=OFF", "-DPCRE2_SUPPORT_LIBREADLINE=OFF", "-DPCRE2_SUPPORT_LIBEDIT=OFF", "-DCMAKE_POSITION_INDEPENDENT_CODE=ON", f"-DCMAKE_INSTALL_PREFIX={ws}", "-DCMAKE_INSTALL_LIBDIR=lib", *tc], tmp, env)
        run(["cmake", "--build", str(pcre_bld), f"-j{jobs}"], tmp, env)
        run(["cmake", "--install", str(pcre_bld)], tmp, env)
        stage_headers(ws, srcs, dns_ver)
        compat_inc = tmp / "compat-inc"
        (compat_inc / "event2").mkdir(parents=True, exist_ok=True)
        (compat_inc / "event2/util.h").write_text(COMPAT_EVENT_UTIL_H, encoding="ascii")
        (compat_inc / "event2/event.h").write_text("#pragma once\n#include <event2/util.h>\n", encoding="ascii")
        (compat_inc / "event2/thread.h").write_text("#pragma once\n", encoding="ascii")
        libs_src, libs_bld = tmp / "libs-src", tmp / "bld-libs"
        libs_src.mkdir()
        (libs_src / "CMakeLists.txt").write_text(LIBS_CMAKE, encoding="ascii")
        run(["cmake", "-S", str(libs_src), "-B", str(libs_bld), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release", f"-DSTAGE_INC={ws / 'include'}", f"-DCOMPAT_INC={compat_inc}", f"-DLDNS_SRC={srcs['ldns']}", f"-DTLD_SRC={srcs['native-libs-common'] / 'conan/recipes/tldregistry'}", f"-DNLC_COMMON={srcs['native-libs-common'] / 'common'}", f"-DDNSLIBS_SRC={srcs['dnslibs']}", f"-DCMAKE_INSTALL_PREFIX={ws}", *tc], tmp, env)
        run(["cmake", "--build", str(libs_bld), f"-j{jobs}"], tmp, env)
        run(["cmake", "--install", str(libs_bld)], tmp, env)
        for rel in REQUIRED_OUTPUTS:
            if not (ws / rel).is_file():
                raise RuntimeError(f"missing staged output: {ws / rel}")
        (ws / ".done").write_text(f"{key}\n", encoding="ascii")
        if stage.exists():
            shutil.rmtree(stage)
        stage.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.move(str(ws), str(stage))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=("host", "android-arm64", "android-armv7"), required=True)
    ap.add_argument("--vendor-cache", type=Path, default=Path(os.environ.get("AWG_VENDOR_CACHE", vm.DEFAULT_CACHE)))
    ap.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    ap.add_argument("--stage-dir", type=Path, default=None)
    ap.add_argument("--ndk-root", default=None)
    ap.add_argument("--android-api", type=int, default=35)
    ap.add_argument("--cflags", default="")
    args = ap.parse_args()
    tarballs, dns_ver, manifest_sha = verify_inputs(args.vendor_cache)
    key = hashlib.sha256(f"pm1:{manifest_sha}:{args.target}:{args.android_api}:{args.cflags.strip()}".encode("ascii")).hexdigest()[:32]
    stage = args.stage_dir.resolve() if args.stage_dir else (args.stage_root / f"{args.target}-{key}").resolve()
    stage.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (stage.parent / f".{stage.name}.lock").open("w", encoding="ascii") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if not stage_ready(stage, key):
            print(f"[vendor-dnslibs] building {args.target} stage {stage}", file=sys.stderr, flush=True)
            build_stage(stage, key, args.target, tarballs, dns_ver, args.ndk_root, args.android_api, args.cflags)
        else:
            print(f"[vendor-dnslibs] cache hit {stage}", file=sys.stderr, flush=True)
    print(stage)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
