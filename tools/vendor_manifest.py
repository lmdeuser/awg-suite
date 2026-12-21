#!/usr/bin/env python3
"""vendor/MANIFEST checker and verified fetcher (SPEC 5.1, 19.4, 19.5).

  tools/vendor_manifest.py check            offline format check (gate step)
  tools/vendor_manifest.py fetch [NAME...]  download + sha256 verify into the cache
  tools/vendor_manifest.py sha256           print the MANIFEST hash for sync.lock.json

Line format (whitespace separated, '#' comments):
  name version url sha256 patches license role
patches is '-' or a comma separated list of android-relative paths.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "vendor" / "MANIFEST"
DEFAULT_CACHE = "/srv/ssd/Android/vendor-cache"
LICENSES = {"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "OpenSSL"}
# Copyleft only by explicit name, each backed by an ADR (0002: libagw, GPL-3.0).
COPYLEFT_ALLOWED = {"libagw": "GPL-3.0-only"}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
COLUMNS = 7
CHUNK = 1 << 16


class ManifestError(Exception):
    pass


@dataclass
class Entry:
    name: str
    version: str
    url: str
    sha256: str
    patches: list[str] = field(default_factory=list)
    license: str = ""
    role: str = ""

    @property
    def filename(self) -> str:
        return f"{self.name}-{self.version}-{self.url.rsplit('/', 1)[-1]}"


def check_text(text: str, root: Path) -> tuple[list[Entry], list[str]]:
    entries: list[Entry] = []
    errors: list[str] = []
    seen: set[str] = set()
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        cols = line.split()
        if len(cols) != COLUMNS:
            errors.append(f"line {no}: expected {COLUMNS} columns, got {len(cols)}")
            continue
        name, version, url, sha, patches, lic, role = cols
        if not NAME_RE.match(name):
            errors.append(f"line {no}: bad name {name!r}")
        if name in seen:
            errors.append(f"line {no}: duplicate name {name!r}")
        seen.add(name)
        if not url.startswith("https://"):
            errors.append(f"line {no}: url must be https: {url}")
        if not SHA_RE.match(sha):
            errors.append(f"line {no}: sha256 must be 64 lowercase hex")
        if lic not in LICENSES and COPYLEFT_ALLOWED.get(name) != lic:
            errors.append(f"line {no}: license {lic!r} not in allowlist")
        plist = [] if patches == "-" else patches.split(",")
        for p in plist:
            if not (root / p).is_file():
                errors.append(f"line {no}: patch file missing: {p}")
        entries.append(Entry(name, version, url, sha, plist, lic, role))
    return entries, errors


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(entry: Entry, cache: Path, opener: Callable = urllib.request.urlopen) -> Path:
    """Return the cached tarball path; raise ManifestError on any hash mismatch."""
    target = cache / entry.filename
    if target.is_file():
        actual = sha256_path(target)
        if actual != entry.sha256:
            raise ManifestError(f"{entry.name}: cached {target} sha256 {actual} != {entry.sha256}")
        return target
    cache.mkdir(parents=True, exist_ok=True)
    scratch = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(scratch), prefix="awg-suite-vendor.") as tmp:
        part = Path(tmp) / entry.filename
        h = hashlib.sha256()
        with opener(entry.url, timeout=120) as resp, part.open("wb") as out:
            for chunk in iter(lambda: resp.read(CHUNK), b""):
                h.update(chunk)
                out.write(chunk)
        actual = h.hexdigest()
        if actual != entry.sha256:
            raise ManifestError(f"{entry.name}: downloaded sha256 {actual} != {entry.sha256}")
        shutil.move(str(part), target)
    return target


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "check"
    if not MANIFEST.is_file():
        print("vendor/MANIFEST missing")
        return 2
    if cmd == "sha256":
        print(sha256_path(MANIFEST))
        return 0
    entries, errors = check_text(MANIFEST.read_text(encoding="ascii"), ROOT)
    for e in errors:
        print(e)
    if cmd == "check":
        print(f"vendor-manifest: entries={len(entries)} errors={len(errors)}")
        return 1 if errors else 0
    if cmd == "fetch" and not errors:
        cache = Path(os.environ.get("AWG_VENDOR_CACHE", DEFAULT_CACHE))
        wanted = set(argv[2:])
        rc = 0
        for entry in entries:
            if wanted and entry.name not in wanted:
                continue
            try:
                print(f"OK   {entry.name} {entry.version} {fetch(entry, cache)}")
            except (ManifestError, OSError) as exc:
                print(f"FAIL {entry.name}: {exc}")
                rc = 2
        return rc
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
