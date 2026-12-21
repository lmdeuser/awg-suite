#!/usr/bin/env python3
"""Static and dependency-report scanner enforcing zero GMS/telemetry/deprecated crypto SDKs."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
SCAN_SUFFIXES = {".kt", ".java", ".kts", ".xml", ".gradle", ".properties", ".toml"}
SKIP_DIRS = {"build", ".gradle", "vendor", "__pycache__", ".git"}


def load_banned_patterns(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing banned SDK list: {path}")
    patterns: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    if not patterns:
        raise ValueError(f"No banned patterns loaded from {path}")
    return patterns


def iter_target_files(root: Path) -> list[Path]:
    files: list[Path] = []
    app_dir = root / "app"
    if app_dir.is_dir():
        for path in sorted(app_dir.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(app_dir).parts
            if any(part in SKIP_DIRS for part in rel_parts):
                continue
            if path.suffix in SCAN_SUFFIXES or path.name.startswith("gradle"):
                files.append(path)
    for top in sorted(root.glob("gradle*")):
        if top.is_file():
            files.append(top)
    return files


def scan_file(path: Path, rel_label: str, patterns: list[str]) -> list[str]:
    hits: list[str] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        for pat in patterns:
            if pat in line:
                hits.append(f"{rel_label}:{lineno}: banned SDK/telemetry reference: {pat}")
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Android tree and dependency reports for banned SDKs.")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--banned-file", type=Path, default=None)
    parser.add_argument("--deps-file", type=Path, action="append", default=[])
    args = parser.parse_args(argv)

    root = args.root.resolve()
    banned_file = (args.banned_file or (root / "tools" / "banned_sdks.txt")).resolve()
    patterns = load_banned_patterns(banned_file)

    files = iter_target_files(root)
    hits: list[str] = []
    for f in files:
        hits.extend(scan_file(f, str(f.relative_to(root)), patterns))

    for deps in args.deps_file:
        if not deps.is_file():
            print(f"missing deps file: {deps}", file=sys.stderr)
            return 1
        hits.extend(scan_file(deps, str(deps), patterns))

    for hit in hits:
        print(hit)
    print(f"{len(files)} app file(s) and {len(args.deps_file)} deps report(s) scanned, {len(hits)} banned hit(s)")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
