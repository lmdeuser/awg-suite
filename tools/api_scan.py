#!/usr/bin/env python3
"""Fail when an Android/JNI call is used without a docs/api-contracts.md row or uses banned telemetry SDKs.

Scans Kotlin/Java (`android.` imports) and C++ (`AWG_JNI` / `android_setsocknetwork` markers).
Exit 2 until there is source to scan.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTRACTS = ROOT / "docs" / "api-contracts.md"
SOURCE_SUFFIXES = {".kt", ".java", ".cpp", ".hpp", ".kts"}
BANNED_PREFIXES = (
    "com.google.android.gms",
    "com.google.firebase",
    "com.crashlytics",
    "io.sentry",
    "com.onesignal",
)


def contract_text() -> str:
    return CONTRACTS.read_text(errors="replace") if CONTRACTS.is_file() else ""


def scan_files(files: list[Path]) -> tuple[set[str], list[str]]:
    used: set[str] = set()
    banned_hits: list[str] = []
    for f in files:
        rel = f.relative_to(ROOT)
        for lineno, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
            for banned in BANNED_PREFIXES:
                if banned in line:
                    banned_hits.append(f"{rel}:{lineno}: banned proprietary/telemetry SDK reference: {banned}")
            if f.suffix in {".kt", ".java"}:
                m = re.search(r"\bandroid\.([A-Za-z0-9_.]+)", line)
                if m:
                    used.add(m.group(1))
            if f.suffix in {".cpp", ".hpp"}:
                for m in re.finditer(r"\bAWG_JNI\s*\(\s*([A-Za-z0-9_]+)", line):
                    used.add(m.group(1))
                if "android_setsocknetwork" in line:
                    used.add("android_setsocknetwork")
    return used, banned_hits


def main() -> int:
    files = [
        f for f in ROOT.rglob("*")
        if f.suffix in SOURCE_SUFFIXES and "build" not in f.parts and "vendor" not in f.parts
    ]
    if not files:
        print("no source files yet")
        return 2
    text = contract_text()
    used, banned_hits = scan_files(files)
    missing = sorted(s for s in used if s.split(".")[-1] not in text)
    for hit in banned_hits:
        print(hit)
    for s in missing:
        print(f"unlisted API: {s}")
    problems = len(banned_hits) + len(missing)
    print(f"{len(files)} source file(s) scanned, {len(missing)} unlisted API use(s), {len(banned_hits)} banned SDK hit(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
