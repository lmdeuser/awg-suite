#!/usr/bin/env python3
"""Deterministic, hash-verified vendor build for OpenSSL + libevent + libunbound."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import fcntl
import hashlib
import os
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import vendor_manifest as vm

ROOT = Path(__file__).resolve().parent.parent
PATCH_REL = "vendor/patches/unbound/0001-outside-network-protect-hook.patch"
SCRATCH_ROOT = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
DEFAULT_STAGE_ROOT = SCRATCH_ROOT / "awg-suite-vendor-dns"
DEFAULT_NDK = Path(os.environ.get("ANDROID_HOME", "/srv/ssd/Android")) / "ndk" / "30.0.16248370"
OPENSSL_OPTS = (
    "no-shared no-tests no-docs no-apps no-dso no-ui-console no-ssl3 no-weak-ssl-ciphers "
    "no-comp no-quic no-srtp no-aria no-bf no-camellia no-cast no-des no-dh no-dsa no-idea "
    "no-md2 no-md4 no-mdc2 no-ocb no-rc2 no-rc4 no-rc5 no-rmd160 no-scrypt no-seed no-siphash "
    "no-siv no-sm2 no-sm3 no-sm4 no-whirlpool"
).split()
REQUIRED_OUTPUTS = (
    "lib/libcrypto.a", "lib/libssl.a", "lib/libevent_core.a", "lib/libunbound.a",
    "include/openssl/ssl.h", "include/event2/event.h", "include/unbound.h", "include/unbound-event.h",
)


def log(msg: str) -> None:
    print(f"[vendor-dns] {msg}", file=sys.stderr, flush=True)


def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> None:
    log(" ".join(shlex.quote(c) for c in cmd))
    subprocess.run(cmd, cwd=str(cwd), env=env, check=True, stdout=sys.stderr)


def stage_ready(stage: Path, key: str) -> bool:
    stamp = stage / ".done"
    return stamp.is_file() and stamp.read_text(encoding="ascii").strip() == key and all(
        (stage / rel).is_file() for rel in REQUIRED_OUTPUTS
    )


def verify_inputs(cache: Path) -> tuple[dict[str, Path], Path, str, str]:
    entries, errors = vm.check_text(vm.MANIFEST.read_text(encoding="ascii"), ROOT)
    if errors:
        raise RuntimeError("vendor/MANIFEST invalid: " + "; ".join(errors))
    by_name = {e.name: e for e in entries}
    tarballs: dict[str, Path] = {}
    for pkg in ("openssl", "libevent", "unbound"):
        entry = by_name[pkg]
        tb = cache / entry.filename
        if not tb.is_file():
            raise RuntimeError(f"missing vendor tarball: {tb}")
        actual = vm.sha256_path(tb)
        if actual != entry.sha256:
            raise RuntimeError(f"{pkg}: sha256 {actual} != {entry.sha256}")
        tarballs[pkg] = tb
    patch = ROOT / PATCH_REL
    if not patch.is_file():
        raise RuntimeError(f"missing unbound patch: {patch}")
    return tarballs, patch, vm.sha256_path(vm.MANIFEST), vm.sha256_path(patch)


def extract_tar(tb: Path, dst: Path) -> Path:
    with tarfile.open(tb, "r:gz") as tf:
        tf.extractall(dst, filter="data")
    dirs = [p for p in dst.iterdir() if p.is_dir()]
    if len(dirs) != 1:
        raise RuntimeError(f"expected single top dir in {tb}, got {len(dirs)}")
    return dirs[0]


def resolve_ndk(ndk_arg: str | None) -> Path:
    for cand in (ndk_arg, os.environ.get("ANDROID_NDK_ROOT"), os.environ.get("ANDROID_NDK_HOME"), str(DEFAULT_NDK)):
        if cand and Path(cand).is_dir():
            return Path(cand).resolve()
    raise RuntimeError("Android NDK root not found")


def build_stage(
    stage: Path, key: str, target: str, tarballs: dict[str, Path], patch: Path,
    ndk_arg: str | None, api: int, extra_cflags: str, extra_ldflags: str,
) -> None:
    jobs = str(max(1, int(os.environ.get("AWG_JOBS") or os.environ.get("CMAKE_BUILD_PARALLEL_LEVEL") or min(3, os.cpu_count() or 1))))
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT), prefix="awg-suite-vdns.") as tmp_str:
        tmp = Path(tmp_str)
        ws = tmp / "stage"
        ws.mkdir(parents=True, exist_ok=True)
        pm = f"-ffile-prefix-map={tmp_str}=/vendor -ffile-prefix-map={tmp.resolve()}=/vendor"
        env = {k: v for k, v in os.environ.items() if not k.startswith("CCACHE")}
        env.update({"TMPDIR": tmp_str, "TEMP": tmp_str, "TMP": tmp_str, "CCACHE_DISABLE": "1", "PYTHONDONTWRITEBYTECODE": "1"})

        if target == "host":
            cc = os.environ.get("CC", "clang")
            ar, ranlib = shutil.which("llvm-ar") or "ar", shutil.which("llvm-ranlib") or "ranlib"
            cflags = f"-O2 -fPIC -ffunction-sections -fdata-sections {pm} {extra_cflags}".strip()
            ldflags = f"-L{ws}/lib {extra_ldflags}".strip()
            ssl_env = {**env, "CC": cc, "AR": ar, "RANLIB": ranlib}
            ssl_cfg = ["linux-x86_64", "--prefix=/", "--openssldir=/etc/ssl", "--libdir=lib", *OPENSSL_OPTS, *shlex.split(cflags)]
            ev_tc = [f"-DCMAKE_C_COMPILER={cc}", f"-DCMAKE_C_FLAGS={cflags}"]
            ub_args = [f"CC={cc}", f"AR={ar}", f"RANLIB={ranlib}", f"CFLAGS={cflags}", f"LDFLAGS={ldflags}"]
        else:
            ndk = resolve_ndk(ndk_arg)
            tbin = ndk / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
            is_v7 = target == "android-armv7"
            triple = "armv7a-linux-androideabi" if is_v7 else "aarch64-linux-android"
            ssl_target = "android-arm" if is_v7 else "android-arm64"
            cmake_abi = "armeabi-v7a" if is_v7 else "arm64-v8a"
            page_flag = "" if is_v7 else "-Wl,-z,max-page-size=16384"
            cc, ar, ranlib = str(tbin / f"{triple}{api}-clang"), str(tbin / "llvm-ar"), str(tbin / "llvm-ranlib")
            if not Path(cc).is_file():
                raise RuntimeError(f"missing NDK compiler: {cc}")
            env["ANDROID_NDK_ROOT"] = str(ndk)
            env["PATH"] = f"{tbin}:{env.get('PATH', '')}"
            cflags = f"-O2 -fPIC -ffunction-sections -fdata-sections -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 {pm} {extra_cflags}".strip()
            ldflags = f"-L{ws}/lib {page_flag} {extra_ldflags}".strip()
            ssl_env = env
            ssl_cfg = [ssl_target, "--prefix=/", "--openssldir=/etc/ssl", "--libdir=lib", *OPENSSL_OPTS, f"-D__ANDROID_API__={api}", *shlex.split(cflags)]
            ev_tc = [
                f"-DCMAKE_TOOLCHAIN_FILE={ndk / 'build' / 'cmake' / 'android.toolchain.cmake'}",
                f"-DANDROID_ABI={cmake_abi}", f"-DANDROID_PLATFORM=android-{api}", "-DANDROID_STL=c++_static",
                "-DCMAKE_HAVE_LIBC_PTHREAD=ON", f"-DCMAKE_C_FLAGS={cflags}",
            ]
            ub_args = [
                f"--host={triple}", f"CC={cc}", f"AR={ar}", f"RANLIB={ranlib}",
                "ac_cv_func_malloc_0_nonnull=yes", "ac_cv_func_realloc_0_nonnull=yes", f"CFLAGS={cflags}", f"LDFLAGS={ldflags}",
            ]

        ssl_src, ssl_bld = extract_tar(tarballs["openssl"], tmp / "src-ssl"), tmp / "bld-ssl"
        ssl_bld.mkdir()
        run(["perl", str(ssl_src / "Configure"), *ssl_cfg], ssl_bld, ssl_env)
        run(["make", f"-j{jobs}", "build_sw"], ssl_bld, ssl_env)
        run(["make", f"DESTDIR={ws}", "install_sw"], ssl_bld, ssl_env)

        ev_src, ev_bld = extract_tar(tarballs["libevent"], tmp / "src-ev"), tmp / "bld-ev"
        run([
            "cmake", "-S", str(ev_src), "-B", str(ev_bld), "-G", "Ninja",
            "-DCMAKE_POLICY_VERSION_MINIMUM=3.5", "-DCMAKE_BUILD_TYPE=Release",
            "-DEVENT__LIBRARY_TYPE=STATIC", "-DEVENT__DISABLE_TESTS=ON", "-DEVENT__DISABLE_REGRESS=ON",
            "-DEVENT__DISABLE_BENCHMARK=ON", "-DEVENT__DISABLE_SAMPLES=ON", "-DEVENT__DISABLE_OPENSSL=ON",
            "-DCMAKE_POSITION_INDEPENDENT_CODE=ON", f"-DCMAKE_INSTALL_PREFIX={ws}", "-DCMAKE_INSTALL_LIBDIR=lib", *ev_tc,
        ], tmp, env)
        run(["cmake", "--build", str(ev_bld), f"-j{jobs}"], tmp, env)
        run(["cmake", "--install", str(ev_bld)], tmp, env)

        ub_src = extract_tar(tarballs["unbound"], tmp / "src-ub")
        run(["patch", "-p1", "--fuzz=0", "-i", str(patch)], ub_src, env)
        run([
            str(ub_src / "configure"), "--enable-event-api", f"--with-libevent={ws}", f"--with-ssl={ws}",
            "--with-libunbound-only", "--without-pythonmodule", "--without-pyunbound",
            "--disable-shared", "--enable-static", "--disable-flto", "--with-pthreads",
            "--prefix=/", "--sysconfdir=/etc", "--with-run-dir=/run", "--with-pidfile=/run/unbound.pid",
            "LEX=:", "YACC=:", *ub_args,
        ], ub_src, env)
        run(["make", f"-j{jobs}", f"DESTDIR={ws}", "LEX=:", "YACC=:", "install-lib"], ub_src, env)

        if stage.exists():
            shutil.rmtree(stage)
        stage.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(ws), str(stage))
        (stage / ".done").write_text(f"{key}\n", encoding="ascii")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=("host", "android-arm64", "android-armv7"), required=True)
    ap.add_argument("--vendor-cache", type=Path, default=Path(os.environ.get("AWG_VENDOR_CACHE", vm.DEFAULT_CACHE)))
    ap.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    ap.add_argument("--stage-dir", type=Path, default=None)
    ap.add_argument("--ndk-root", default=None)
    ap.add_argument("--android-api", type=int, default=35)
    ap.add_argument("--cflags", default="")
    ap.add_argument("--ldflags", default="")
    args = ap.parse_args()

    tarballs, patch, m_sha, p_sha = verify_inputs(args.vendor_cache)
    key = hashlib.sha256(f"pm1:{m_sha}:{p_sha}:{args.target}:{args.android_api}:{args.cflags.strip()}:{args.ldflags.strip()}".encode("ascii")).hexdigest()[:32]
    stage = args.stage_dir.resolve() if args.stage_dir else (args.stage_root / f"{args.target}-{key}").resolve()
    stage.parent.mkdir(parents=True, exist_ok=True)
    with (stage.parent / f".{stage.name}.lock").open("w", encoding="ascii") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if not stage_ready(stage, key):
            log(f"building {args.target} stage {stage}")
            build_stage(stage, key, args.target, tarballs, patch, args.ndk_root, args.android_api, args.cflags, args.ldflags)
        else:
            log(f"cache hit {stage}")
    print(stage)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
