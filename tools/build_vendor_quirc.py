#!/usr/bin/env python3
"""Deterministic, hash-verified vendor unpack & static build for quirc 1.2."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import concurrent.futures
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
SCRATCH_ROOT = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
DEFAULT_STAGE_ROOT = SCRATCH_ROOT / "awg-suite-vendor-quirc"
DEFAULT_NDK = Path(os.environ.get("ANDROID_HOME", "/srv/ssd/Android")) / "ndk" / "30.0.16248370"
QUIRC_SRCS = ("quirc.c", "decode.c", "identify.c", "version_db.c")


def log(msg: str) -> None:
    print(f"[vendor-quirc] {msg}", file=sys.stderr, flush=True)


def verify_input(cache: Path) -> tuple[Path, str]:
    entries, errors = vm.check_text(vm.MANIFEST.read_text(encoding="ascii"), ROOT)
    if errors:
        raise RuntimeError("vendor/MANIFEST invalid: " + "; ".join(errors))
    by_name = {e.name: e for e in entries}
    entry = by_name.get("quirc")
    if entry is None:
        raise RuntimeError("missing quirc in vendor/MANIFEST")
    tb = cache / entry.filename
    if not tb.is_file():
        raise RuntimeError(f"missing vendor archive: {tb}")
    actual = vm.sha256_path(tb)
    if actual != entry.sha256:
        raise RuntimeError(f"quirc: sha256 {actual} != {entry.sha256}")
    return tb, vm.sha256_path(vm.MANIFEST)


def extract_tar(tb: Path, dst: Path) -> Path:
    dst_res = dst.resolve()
    with tarfile.open(tb, "r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            rel = Path(m.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise RuntimeError(f"unsafe tar path: {m.name}")
            if m.issym() or m.islnk() or not (m.isreg() or m.isdir()):
                raise RuntimeError(f"unsafe tar entry type: {m.name}")
            target = (dst_res / rel).resolve()
            if target != dst_res and dst_res not in target.parents:
                raise RuntimeError(f"tar path escapes root: {m.name}")
        tf.extractall(dst_res, members=members, filter="data")
    dirs = [p for p in dst_res.iterdir() if p.is_dir()]
    if len(dirs) != 1:
        raise RuntimeError(f"expected single top dir in {tb}, got {len(dirs)}")
    return dirs[0]


def resolve_ndk(ndk_arg: str | None) -> Path:
    for cand in (ndk_arg, os.environ.get("ANDROID_NDK_ROOT"), os.environ.get("ANDROID_NDK_HOME"), str(DEFAULT_NDK)):
        if cand and Path(cand).is_dir():
            return Path(cand).resolve()
    raise RuntimeError("Android NDK root not found")


def stage_ready(stage: Path, key: str, extract_only: bool) -> bool:
    if stage.is_symlink():
        raise RuntimeError("linked quirc stage")
    if not stage.exists():
        return False
    if not stage.is_dir() or stage.stat().st_uid != os.getuid():
        raise RuntimeError("foreign quirc stage")
    required = [".done", "include/quirc.h", "src/lib/quirc.h"]
    if not extract_only:
        required.append("lib/libquirc.a")
    for name in required:
        item = stage / name
        if not item.is_file() or item.resolve() != item or item.stat().st_uid != os.getuid():
            raise RuntimeError(f"unrecognized quirc stage: {stage}")
    if (stage / ".done").read_text(encoding="ascii").strip() != key:
        raise RuntimeError("quirc stage key mismatch")
    return True


def build_stage(
    stage: Path, key: str, tb: Path, extract_only: bool, target: str,
    ndk_arg: str | None, api: int, extra_cflags: str,
) -> None:
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT), prefix="awg-suite-vquirc.") as tmp_str:
        ws = Path(tmp_str) / "stage"
        ex = Path(tmp_str) / "ex"
        ex.mkdir(parents=True, exist_ok=True)
        ws.mkdir(parents=True, exist_ok=True)
        src_dir = extract_tar(tb, ex)
        shutil.move(str(src_dir), str(ws / "src"))
        lib_dir = ws / "src" / "lib"
        (ws / "include").mkdir(parents=True, exist_ok=True)
        shutil.copy2(lib_dir / "quirc.h", ws / "include" / "quirc.h")
        if not extract_only:
            srcs = [lib_dir / name for name in QUIRC_SRCS]
            for s in srcs:
                if not s.is_file():
                    raise RuntimeError(f"missing quirc source: {s}")
            pm = f"-ffile-prefix-map={tmp_str}=/vendor -ffile-prefix-map={Path(tmp_str).resolve()}=/vendor"
            if target == "host":
                cc = os.environ.get("CC", "clang")
                ar = shutil.which("llvm-ar") or "ar"
                cflags = f"-std=c11 -O2 -fPIC -ffunction-sections -fdata-sections -Wall -Wextra {pm} {extra_cflags}".strip()
            else:
                ndk = resolve_ndk(ndk_arg)
                tbin = ndk / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
                triple = "armv7a-linux-androideabi" if target == "android-armv7" else "aarch64-linux-android"
                cc, ar = str(tbin / f"{triple}{api}-clang"), str(tbin / "llvm-ar")
                if not Path(cc).is_file():
                    raise RuntimeError(f"missing NDK compiler: {cc}")
                cflags = f"-std=c11 -O2 -fPIC -ffunction-sections -fdata-sections -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 {pm} {extra_cflags}".strip()
            env = {k: v for k, v in os.environ.items() if not k.startswith("CCACHE")}
            env.update({"TMPDIR": tmp_str, "CCACHE_DISABLE": "1", "PYTHONDONTWRITEBYTECODE": "1"})
            obj_dir = Path(tmp_str) / "obj"
            obj_dir.mkdir()
            inc_flags = [f"-I{lib_dir}"]
            c_flags = shlex.split(cflags)

            def compile_one(idx_src: tuple[int, Path]) -> str:
                idx, src = idx_src
                obj = obj_dir / f"{idx:02d}_{src.stem}.o"
                subprocess.run([cc, *c_flags, *inc_flags, "-c", str(src), "-o", str(obj)], env=env, check=True, stdout=sys.stderr)
                return str(obj)

            workers = max(1, int(os.environ.get("AWG_JOBS") or os.environ.get("CMAKE_BUILD_PARALLEL_LEVEL") or min(3, os.cpu_count() or 1)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                objs = list(pool.map(compile_one, enumerate(srcs)))
            (ws / "lib").mkdir(parents=True, exist_ok=True)
            subprocess.run([ar, "rcs", str(ws / "lib" / "libquirc.a"), *objs], env=env, check=True, stdout=sys.stderr)
        (ws / ".done").write_text(f"{key}\n", encoding="ascii")
        if stage.is_symlink() or stage.exists():
            raise RuntimeError("quirc destination already exists")
        ws.rename(stage)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=("host", "android-arm64", "android-armv7"), default="host")
    ap.add_argument("--vendor-cache", type=Path, default=Path(os.environ.get("AWG_VENDOR_CACHE", vm.DEFAULT_CACHE)))
    ap.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    ap.add_argument("--stage-dir", type=Path, default=None)
    ap.add_argument("--ndk-root", default=None)
    ap.add_argument("--android-api", type=int, default=35)
    ap.add_argument("--cflags", default="")
    ap.add_argument("--extract-only", action="store_true")
    args = ap.parse_args()

    tb, m_sha = verify_input(args.vendor_cache)
    key = hashlib.sha256(
        f"pm1:{m_sha}:{args.extract_only}:{args.target}:{args.android_api}:{args.cflags.strip()}".encode("ascii")
    ).hexdigest()[:28]
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    root = DEFAULT_STAGE_ROOT.parent.resolve(strict=True) / DEFAULT_STAGE_ROOT.name
    if args.stage_root not in (DEFAULT_STAGE_ROOT, root):
        raise RuntimeError("expected project quirc scratch root")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or not root.is_dir() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o022:
        raise RuntimeError("unsafe quirc scratch root")
    stage = root / (f"extract-{key}" if args.extract_only else f"{args.target}-{key}")
    if args.stage_dir and args.stage_dir not in (stage, DEFAULT_STAGE_ROOT / stage.name):
        raise RuntimeError("unexpected quirc stage path")
    lock = root / f".{stage.name}.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+") as lf:
        if not lock.is_file() or os.fstat(fd).st_uid != os.getuid() or os.fstat(fd).st_nlink != 1:
            raise RuntimeError("unsafe quirc stage lock")
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if not stage_ready(stage, key, args.extract_only):
            log(f"staging quirc ({'extract' if args.extract_only else args.target}) into {stage}")
            build_stage(stage, key, tb, args.extract_only, args.target, args.ndk_root, args.android_api, args.cflags)
    print(stage / "src" if args.extract_only else stage)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
