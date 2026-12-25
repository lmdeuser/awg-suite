#!/usr/bin/env python3
"""Deterministic, hash-verified vendor unpack & static build for lwIP 2.2.1 (NO_SYS=1 IPv4 core)."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import concurrent.futures
import fcntl
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

import vendor_manifest as vm

ROOT = Path(__file__).resolve().parent.parent
SCRATCH_ROOT = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
DEFAULT_STAGE_ROOT = SCRATCH_ROOT / "awg-suite-vendor-lwip"
DEFAULT_NDK = Path(os.environ.get("ANDROID_HOME", "/srv/ssd/Android")) / "ndk" / "30.0.16248370"
DEFAULT_PORT_DIR = ROOT / "core" / "netstack" / "src" / "lwip_port"


def log(msg: str) -> None:
    print(f"[vendor-lwip] {msg}", file=sys.stderr, flush=True)


def verify_input(cache: Path) -> tuple[Path, str]:
    entries, errors = vm.check_text(vm.MANIFEST.read_text(encoding="ascii"), ROOT)
    if errors:
        raise RuntimeError("vendor/MANIFEST invalid: " + "; ".join(errors))
    by_name = {e.name: e for e in entries}
    entry = by_name.get("lwip")
    if entry is None:
        raise RuntimeError("missing lwip in vendor/MANIFEST")
    zb = cache / entry.filename
    if not zb.is_file():
        raise RuntimeError(f"missing vendor archive: {zb}")
    actual = vm.sha256_path(zb)
    if actual != entry.sha256:
        raise RuntimeError(f"lwip: sha256 {actual} != {entry.sha256}")
    return zb, vm.sha256_path(vm.MANIFEST)


def extract_zip(zb: Path, dst: Path) -> Path:
    dst_res = dst.resolve()
    with zipfile.ZipFile(zb, "r") as zf:
        for info in zf.infolist():
            rel = Path(info.filename)
            if rel.is_absolute() or ".." in rel.parts:
                raise RuntimeError(f"unsafe zip path: {info.filename}")
            target = (dst_res / rel).resolve()
            if target != dst_res and dst_res not in target.parents:
                raise RuntimeError(f"zip path escapes root: {info.filename}")
        zf.extractall(dst_res)
    dirs = [p for p in dst_res.iterdir() if p.is_dir()]
    if len(dirs) != 1:
        raise RuntimeError(f"expected single top dir in {zb}, got {len(dirs)}")
    return dirs[0]


def parse_lwip_srcs(filelists: Path, src_dir: Path) -> list[Path]:
    text = filelists.read_text(encoding="ascii", errors="replace")
    srcs: list[Path] = []
    for var in ("lwipcore_SRCS", "lwipcore4_SRCS"):
        m = re.search(rf"set\s*\(\s*{var}\s+(.*?)\)", text, re.S)
        if not m:
            raise RuntimeError(f"missing {var} in {filelists}")
        for tok in m.group(1).split():
            if tok.startswith("${LWIP_DIR}/"):
                p = src_dir / tok[len("${LWIP_DIR}/"):]
                if not p.is_file():
                    raise RuntimeError(f"missing lwIP source: {p}")
                srcs.append(p)
    return srcs


def resolve_ndk(ndk_arg: str | None) -> Path:
    for cand in (ndk_arg, os.environ.get("ANDROID_NDK_ROOT"), os.environ.get("ANDROID_NDK_HOME"), str(DEFAULT_NDK)):
        if cand and Path(cand).is_dir():
            return Path(cand).resolve()
    raise RuntimeError("Android NDK root not found")


def port_hash(port_dir: Path) -> str:
    h = hashlib.sha256()
    for rel in ("lwipopts.h", "arch/cc.h", "arch/sys_arch.h"):
        p = port_dir / rel
        if not p.is_file():
            raise RuntimeError(f"missing lwIP port header: {p}")
        h.update(rel.encode("ascii"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()[:16]


def stage_ready(stage: Path, key: str, extract_only: bool) -> bool:
    stamp = stage / ".done"
    if not (stamp.is_file() and stamp.read_text(encoding="ascii").strip() == key):
        return False
    if not (stage / "src" / "src" / "Filelists.cmake").is_file():
        return False
    return True if extract_only else (stage / "lib" / "liblwipcore.a").is_file()


def build_stage(
    stage: Path, key: str, zb: Path, extract_only: bool, target: str,
    port_dir: Path, ndk_arg: str | None, api: int, extra_cflags: str,
) -> None:
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT), prefix="awg-suite-vlwip.") as tmp_str:
        ws = Path(tmp_str) / "stage"
        ex = Path(tmp_str) / "ex"
        ex.mkdir(parents=True, exist_ok=True)
        ws.mkdir(parents=True, exist_ok=True)
        src_dir = extract_zip(zb, ex)
        shutil.move(str(src_dir), str(ws / "src"))
        if not extract_only:
            srcs = parse_lwip_srcs(ws / "src" / "src" / "Filelists.cmake", ws / "src")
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
            inc_flags = [f"-I{port_dir}", f"-I{ws / 'src' / 'src' / 'include'}"]
            c_flags = shlex.split(cflags)

            def compile_one(idx_src: tuple[int, Path]) -> str:
                idx, src = idx_src
                obj = obj_dir / f"{idx:03d}_{src.stem}.o"
                subprocess.run([cc, *c_flags, *inc_flags, "-c", str(src), "-o", str(obj)], env=env, check=True, stdout=sys.stderr)
                return str(obj)

            workers = max(1, int(os.environ.get("AWG_JOBS") or os.environ.get("CMAKE_BUILD_PARALLEL_LEVEL") or min(3, os.cpu_count() or 1)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                objs = list(pool.map(compile_one, enumerate(srcs)))
            (ws / "lib").mkdir(parents=True, exist_ok=True)
            subprocess.run([ar, "rcs", str(ws / "lib" / "liblwipcore.a"), *objs], env=env, check=True, stdout=sys.stderr)
        if stage.exists():
            shutil.rmtree(stage)
        stage.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(ws), str(stage))
        (stage / ".done").write_text(f"{key}\n", encoding="ascii")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=("host", "android-arm64", "android-armv7"), default="host")
    ap.add_argument("--vendor-cache", type=Path, default=Path(os.environ.get("AWG_VENDOR_CACHE", vm.DEFAULT_CACHE)))
    ap.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    ap.add_argument("--stage-dir", type=Path, default=None)
    ap.add_argument("--port-dir", type=Path, default=DEFAULT_PORT_DIR)
    ap.add_argument("--ndk-root", default=None)
    ap.add_argument("--android-api", type=int, default=35)
    ap.add_argument("--cflags", default="")
    ap.add_argument("--extract-only", action="store_true")
    args = ap.parse_args()

    zb, m_sha = verify_input(args.vendor_cache)
    p_sha = "extract" if args.extract_only else port_hash(args.port_dir.resolve())
    key = hashlib.sha256(
        f"pm1:{m_sha}:{args.extract_only}:{args.target}:{args.android_api}:{p_sha}:{args.cflags.strip()}".encode("ascii")
    ).hexdigest()[:28]
    stage = args.stage_dir.resolve() if args.stage_dir else (
        args.stage_root / (f"extract-{key}" if args.extract_only else f"{args.target}-{key}")
    ).resolve()
    stage.parent.mkdir(parents=True, exist_ok=True)
    with (stage.parent / f".{stage.name}.lock").open("w", encoding="ascii") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if not stage_ready(stage, key, args.extract_only):
            log(f"staging lwIP ({'extract' if args.extract_only else args.target}) into {stage}")
            build_stage(stage, key, zb, args.extract_only, args.target, args.port_dir.resolve(), args.ndk_root, args.android_api, args.cflags)
    print(stage / "src" if args.extract_only else stage)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
