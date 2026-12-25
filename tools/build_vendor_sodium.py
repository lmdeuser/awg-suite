#!/usr/bin/env python3
"""Deterministic, hash-verified static build for libsodium 1.0.22."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import fcntl
import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import vendor_manifest as vm

ROOT = Path(__file__).resolve().parent.parent
SCRATCH_ROOT = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
DEFAULT_STAGE_ROOT = SCRATCH_ROOT / "awg-suite-vendor-sodium"


def log(msg: str) -> None:
    print(f"[vendor-sodium] {msg}", file=sys.stderr, flush=True)


def verify_input(cache: Path) -> tuple[Path, str]:
    entries, errors = vm.check_text(vm.MANIFEST.read_text(encoding="ascii"), ROOT)
    if errors:
        raise RuntimeError("vendor/MANIFEST invalid: " + "; ".join(errors))
    entry = next((e for e in entries if e.name == "libsodium"), None)
    if entry is None:
        raise RuntimeError("missing libsodium in vendor/MANIFEST")
    tb = cache / entry.filename
    if not tb.is_file():
        raise RuntimeError(f"missing vendor archive: {tb}")
    actual = vm.sha256_path(tb)
    if actual != entry.sha256:
        raise RuntimeError(f"libsodium: sha256 {actual} != {entry.sha256}")
    return tb, vm.sha256_path(vm.MANIFEST)


def extract_tar(tb: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    root = dst.resolve()
    with tarfile.open(tb, "r:gz") as tf:
        for member in tf.getmembers():
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts or member.issym() or member.islnk():
                raise RuntimeError(f"unsafe tar entry: {member.name}")
            if not (member.isreg() or member.isdir()):
                raise RuntimeError(f"unsafe tar entry type: {member.name}")
            target = (root / rel).resolve()
            if target != root and root not in target.parents:
                raise RuntimeError(f"tar path escapes root: {member.name}")
        tf.extractall(root, filter="data")
    dirs = [p for p in root.iterdir() if p.is_dir()]
    if len(dirs) != 1:
        raise RuntimeError(f"expected one top-level directory in {tb}")
    return dirs[0]


def stage_ready(stage: Path, key: str) -> bool:
    if stage.is_symlink() or not stage.is_dir() or stage.stat().st_uid != os.getuid():
        return False
    required = (".done", "lib/libsodium.a", "include/sodium.h")
    for name in required:
        item = stage / name
        if not item.is_file() or item.resolve() != item or item.stat().st_uid != os.getuid():
            return False
    return (stage / ".done").read_text(encoding="ascii").strip() == key


def build_stage(stage: Path, key: str, tb: Path, target: str, ndk: Path | None, api: int, cflags: str) -> None:
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT), prefix="awg-suite-vnsodium.") as tmp_str:
        tmp = Path(tmp_str)
        src = extract_tar(tb, tmp / "ex")
        build = tmp / "build"
        build.mkdir()
        out = tmp / "stage"
        pm = f"-ffile-prefix-map={tmp_str}=/vendor -ffile-prefix-map={tmp.resolve()}=/vendor"
        env = os.environ.copy()
        env["TMPDIR"] = tmp_str
        env["CFLAGS"] = f"-O2 -fPIC -ffunction-sections -fdata-sections {pm} {cflags}".strip()
        configure = [str(src / "configure"), f"--prefix={out}", "--disable-shared", "--enable-static", "--disable-dependency-tracking"]
        if target in ("android-arm64", "android-armv7"):
            if ndk is None:
                raise RuntimeError("Android NDK root is required")
            tbin = ndk / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
            triple = "armv7a-linux-androideabi" if target == "android-armv7" else "aarch64-linux-android"
            env["CC"] = str(tbin / f"{triple}{api}-clang")
            env["AR"] = str(tbin / "llvm-ar")
            env["RANLIB"] = str(tbin / "llvm-ranlib")
            configure.append(f"--host={triple}")
        jobs = str(max(1, int(os.environ.get("AWG_JOBS") or os.environ.get("CMAKE_BUILD_PARALLEL_LEVEL") or min(3, os.cpu_count() or 1))))
        subprocess.run(configure, cwd=build, env=env, check=True, stdout=sys.stderr)
        subprocess.run(["make", f"-j{jobs}"], cwd=build, env=env, check=True, stdout=sys.stderr)
        subprocess.run(["make", "install"], cwd=build, env=env, check=True, stdout=sys.stderr)
        (out / ".done").write_text(f"{key}\n", encoding="ascii")
        if stage.exists():
            raise RuntimeError("sodium destination already exists")
        out.rename(stage)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=("host", "android-arm64", "android-armv7"), default="host")
    ap.add_argument("--vendor-cache", type=Path, default=Path(os.environ.get("AWG_VENDOR_CACHE", vm.DEFAULT_CACHE)))
    ap.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    ap.add_argument("--ndk-root", type=Path, default=None)
    ap.add_argument("--android-api", type=int, default=35)
    ap.add_argument("--cflags", default="")
    args = ap.parse_args()
    tb, manifest_sha = verify_input(args.vendor_cache)
    key = hashlib.sha256(f"pm1:{manifest_sha}:{args.target}:{args.android_api}:{args.cflags.strip()}".encode("ascii")).hexdigest()[:28]
    root = args.stage_root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    stage = root / f"{args.target}-{key}"
    with (root / f".{stage.name}.lock").open("a+", encoding="ascii") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if not stage_ready(stage, key):
            if stage.exists():
                raise RuntimeError(f"unrecognized sodium stage: {stage}")
            log(f"building {args.target} into {stage}")
            build_stage(stage, key, tb, args.target, args.ndk_root, args.android_api, args.cflags)
    print(stage)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
