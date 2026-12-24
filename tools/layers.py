#!/usr/bin/env python3
"""Enforce SPEC 5.5: layer direction, no sideways links, no src/ or header vendor/ includes.

Exit 2 while the source tree does not exist yet (M0-008 creates it).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOWED = {"L0": {"L0"}, "L1": {"L0"}, "L2": {"L0", "L1"}, "L3": {"L0", "L1", "L2"}}
LAYER_OF_DIR = {
    "jni": "L0", "net": "L1", "awg": "L1", "resolver": "L1", "filter": "L1",
    "netstack": "L1", "policy": "L2", "horizon": "L2", "feed": "L2",
    "consistency": "L2", "bootstrap": "L2", "gateway": "L2", "service": "L3",
    "ctrl": "L3",
}


def source_dirs() -> list[Path]:
    core = ROOT / "core"
    if not core.is_dir():
        return []
    return sorted(p for p in core.iterdir() if p.is_dir() and p.name != "include")


def check_cmake_links(module_dir: Path, layer: str, errors: list[str]) -> None:
    cmake = module_dir / "CMakeLists.txt"
    if not cmake.is_file():
        return
    text = cmake.read_text(errors="replace")
    for body in re.findall(r"target_link_libraries\s*\(([^)]*)\)", text, re.S):
        for tok in body.split():
            cand = tok.removeprefix("awg_")
            if cand in LAYER_OF_DIR and cand != module_dir.name:
                target_layer = LAYER_OF_DIR[cand]
                if target_layer not in ALLOWED[layer]:
                    errors.append(
                        f"{cmake.relative_to(ROOT)}: {layer} links {cand} ({target_layer})"
                    )


def main() -> int:
    dirs = source_dirs()
    if not dirs:
        print("no core/ modules yet")
        return 2
    errors: list[str] = []
    for d in dirs:
        layer = LAYER_OF_DIR.get(d.name)
        if layer is None:
            errors.append(f"{d.name}: directory has no assigned layer")
            continue
        check_cmake_links(d, layer, errors)
        files = (
            list(d.rglob("*.cpp"))
            + list(d.rglob("*.hpp"))
            + list(d.rglob("*.h"))
        )
        for src in files:
            is_header = src.suffix in {".hpp", ".h"}
            for inc in re.findall(r'#include\s+[<"]([^>"]+)[>"]', src.read_text(errors="replace")):
                parts = Path(inc).parts
                if not parts:
                    continue
                if "vendor" in parts:
                    if is_header:
                        errors.append(f"{src.relative_to(ROOT)}: header includes vendor/: {inc}")
                    continue
                if parts[0] == "." or inc.startswith("awgcore/"):
                    continue
                other = parts[1] if parts[0] == ".." and len(parts) > 1 else parts[0]
                if other in LAYER_OF_DIR and other != d.name:
                    if LAYER_OF_DIR[other] not in ALLOWED[layer]:
                        errors.append(
                            f"{src.relative_to(ROOT)}: {layer} includes {other} ({LAYER_OF_DIR[other]})"
                        )
                if "src" in parts and len(parts) > 2:
                    errors.append(
                        f"{src.relative_to(ROOT)}: include reaches into another module's src/: {inc}"
                    )
    for e in errors:
        print(e)
    print(f"{len(dirs)} module(s) checked, {len(errors)} violation(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
