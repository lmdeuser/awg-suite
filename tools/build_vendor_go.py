#!/usr/bin/env python3
"""Deterministic, hash-verified offline Go workspace stager for awgbridge."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import fcntl
import hashlib
import os
import shlex
import shutil
import tarfile
import tempfile
from pathlib import Path

import vendor_manifest as vm

ROOT = Path(__file__).resolve().parent.parent
GO_BRIDGE_DIR = ROOT / "app" / "go" / "awgbridge"
SCRATCH_ROOT = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
DEFAULT_STAGE_ROOT = SCRATCH_ROOT / "awg-suite-vendor-go"
GO_PKGS = ("amneziawg-go", "golang-x-crypto", "golang-x-net", "golang-x-sys", "libagw")


def stage_ready(stage: Path, key: str) -> bool:
    stamp = stage / ".done"
    return (
        stamp.is_file()
        and stamp.read_text(encoding="ascii").strip() == key
        and (stage / "go.work").is_file()
        and all((stage / pkg / "go.mod").is_file() for pkg in GO_PKGS)
    )


def verify_inputs(cache: Path) -> tuple[dict[str, Path], str]:
    entries, errors = vm.check_text(vm.MANIFEST.read_text(encoding="ascii"), ROOT)
    if errors:
        raise RuntimeError("vendor/MANIFEST invalid: " + "; ".join(errors))
    by_name = {e.name: e for e in entries}
    tarballs: dict[str, Path] = {}
    for pkg in GO_PKGS:
        entry = by_name.get(pkg)
        if entry is None:
            raise RuntimeError(f"missing {pkg} in vendor/MANIFEST")
        tb = cache / entry.filename
        if not tb.is_file():
            raise RuntimeError(f"missing vendor tarball: {tb}")
        actual = vm.sha256_path(tb)
        if actual != entry.sha256:
            raise RuntimeError(f"{pkg}: sha256 {actual} != {entry.sha256}")
        tarballs[pkg] = tb
    return tarballs, vm.sha256_path(vm.MANIFEST)


def extract_tar(tb: Path, dst: Path) -> Path:
    with tarfile.open(tb, "r:gz") as tf:
        tf.extractall(dst, filter="data")
    dirs = [p for p in dst.iterdir() if p.is_dir()]
    if len(dirs) != 1:
        raise RuntimeError(f"expected single top dir in {tb}, got {len(dirs)}")
    return dirs[0]


def build_stage(stage: Path, key: str, tarballs: dict[str, Path]) -> None:
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT), prefix="awg-suite-vgo.") as tmp_str:
        ws = Path(tmp_str) / "stage"
        ws.mkdir(parents=True, exist_ok=True)
        for pkg in GO_PKGS:
            ex = ws / f"_ex_{pkg}"
            ex.mkdir()
            src = extract_tar(tarballs[pkg], ex)
            shutil.move(str(src), str(ws / pkg))
            shutil.rmtree(ex)
        lines = [
            "go 1.27.0",
            "",
            "use (",
            f"\t{GO_BRIDGE_DIR}",
            *[f"\t{stage / pkg}" for pkg in GO_PKGS],
            ")",
            "",
        ]
        (ws / "go.work").write_text("\n".join(lines), encoding="ascii")
        if stage.exists():
            shutil.rmtree(stage)
        stage.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(ws), str(stage))
        (stage / ".done").write_text(f"{key}\n", encoding="ascii")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor-cache", type=Path, default=Path(os.environ.get("AWG_VENDOR_CACHE", vm.DEFAULT_CACHE)))
    ap.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    ap.add_argument("--stage-dir", type=Path, default=None)
    ap.add_argument("--print-env", action="store_true")
    ap.add_argument("--print-gowork", action="store_true")
    args = ap.parse_args()

    tarballs, m_sha = verify_inputs(args.vendor_cache)
    key = hashlib.sha256(f"{m_sha}:{GO_BRIDGE_DIR}".encode("ascii")).hexdigest()[:24]
    stage = args.stage_dir.resolve() if args.stage_dir else (args.stage_root / key).resolve()
    stage.parent.mkdir(parents=True, exist_ok=True)
    with (stage.parent / f".{stage.name}.lock").open("w", encoding="ascii") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if not stage_ready(stage, key):
            build_stage(stage, key, tarballs)
    gowork = stage / "go.work"
    if args.print_env:
        gotmp = SCRATCH_ROOT / "awg-suite-gotmp"
        gocache = SCRATCH_ROOT / "awg-suite-gocache"
        gopath = SCRATCH_ROOT / "awg-suite-gopath"
        for d in (gotmp, gocache, gopath):
            d.mkdir(parents=True, exist_ok=True)
        for k, v in (
            ("GOWORK", str(gowork)),
            ("GOPROXY", "off"),
            ("GOSUMDB", "off"),
            ("GOTMPDIR", str(gotmp)),
            ("GOCACHE", str(gocache)),
            ("GOPATH", str(gopath)),
        ):
            print(f"export {k}={shlex.quote(v)}")
    elif args.print_gowork:
        print(gowork)
    else:
        print(stage)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
