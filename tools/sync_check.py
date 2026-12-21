#!/usr/bin/env python3
"""Verify sync.lock.json consistency with VERSION_CODE, parity vectors, and vendor manifests."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
REQUIRED_KEYS = {
    "schema_version",
    "android_app_version",
    "version_code",
    "policy_contract_version",
    "references",
    "vendor_manifest_sha256",
    "parity_vectors_sha256",
}
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_vectors_sha256(vectors_dir: Path) -> str | None:
    files = sorted(vectors_dir.glob("*.json")) if vectors_dir.is_dir() else []
    if not files:
        return None
    h = hashlib.sha256()
    for p in files:
        data = p.read_bytes()
        h.update(f"{p.name}\0{len(data)}\0".encode("utf-8"))
        h.update(data)
    return h.hexdigest()


def is_pos_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def validate_files_sha256(name: str, mapping: object, errors: list[str]) -> None:
    if not isinstance(mapping, dict) or not mapping:
        errors.append(f"{name}: missing or empty files_sha256")
        return
    for rel, digest in mapping.items():
        if not isinstance(rel, str) or not rel or not isinstance(digest, str) or not HEX64_RE.match(digest):
            errors.append(f"{name}: invalid files_sha256 entry for {rel!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate sync.lock.json and parity vector digest.")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--print-vectors-sha256", action="store_true")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    vectors_dir = root / "tests" / "parity" / "vectors"

    if args.print_vectors_sha256:
        digest = compute_vectors_sha256(vectors_dir)
        print("null" if digest is None else digest)
        return 0

    lock_path = root / "sync.lock.json"
    version_code_path = root / "VERSION_CODE"
    vendor_manifest = root / "vendor" / "MANIFEST"

    if not lock_path.is_file():
        print("missing sync.lock.json")
        return 1
    try:
        lock = json.loads(lock_path.read_text(encoding="ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"invalid sync.lock.json: {exc}")
        return 1
    if not isinstance(lock, dict):
        print("invalid sync.lock.json: root must be a JSON object")
        return 1

    errors: list[str] = []
    missing = sorted(REQUIRED_KEYS - lock.keys())
    if missing:
        errors.append(f"missing sync.lock.json keys: {missing}")

    if not is_pos_int(lock.get("schema_version")):
        errors.append(f"invalid schema_version: {lock.get('schema_version')!r}")
    if not is_pos_int(lock.get("policy_contract_version")):
        errors.append(f"invalid policy_contract_version: {lock.get('policy_contract_version')!r}")

    app_ver = lock.get("android_app_version")
    if not isinstance(app_ver, str) or not SEMVER_RE.match(app_ver):
        errors.append(f"invalid semver android_app_version: {app_ver!r}")

    vc = lock.get("version_code")
    if not is_pos_int(vc):
        errors.append(f"invalid sync.lock.json version_code: {vc!r}")

    if not version_code_path.is_file():
        errors.append("missing VERSION_CODE")
    else:
        raw_vc = version_code_path.read_text(encoding="ascii").strip()
        if not raw_vc.isdigit() or int(raw_vc) <= 0:
            errors.append(f"invalid VERSION_CODE: {raw_vc!r}")
        elif is_pos_int(vc) and int(raw_vc) != vc:
            errors.append(f"VERSION_CODE ({raw_vc}) != sync.lock.json version_code ({vc})")

    refs = lock.get("references") if isinstance(lock.get("references"), dict) else {}
    nm_ref = refs.get("networkmanager_amneziawg") if isinstance(refs.get("networkmanager_amneziawg"), dict) else {}
    gb_ref = refs.get("homegw") if isinstance(refs.get("homegw"), dict) else {}

    nm_sha = nm_ref.get("commit_sha")
    if not isinstance(nm_sha, str) or not HEX40_RE.match(nm_sha):
        errors.append(f"networkmanager_amneziawg: invalid commit_sha {nm_sha!r}")
    validate_files_sha256("networkmanager_amneziawg", nm_ref.get("files_sha256"), errors)

    gb_manifest_sha = gb_ref.get("source_manifest_sha256")
    if not isinstance(gb_manifest_sha, str) or not HEX64_RE.match(gb_manifest_sha):
        errors.append(f"homegw: invalid source_manifest_sha256 {gb_manifest_sha!r}")
    validate_files_sha256("homegw", gb_ref.get("files_sha256"), errors)

    vm_sha = lock.get("vendor_manifest_sha256")
    if not isinstance(vm_sha, str) or not HEX64_RE.match(vm_sha):
        errors.append(f"invalid vendor_manifest_sha256: {vm_sha!r}")
    elif not vendor_manifest.is_file():
        errors.append(f"missing vendor/MANIFEST: {vendor_manifest}")
    else:
        actual_vm = sha256_file(vendor_manifest)
        if vm_sha != actual_vm:
            errors.append(f"vendor/MANIFEST sha256 ({actual_vm}) != sync.lock.json ({vm_sha})")

    actual_vec = compute_vectors_sha256(vectors_dir)
    locked_vec = lock.get("parity_vectors_sha256")
    if actual_vec is None:
        if locked_vec is not None:
            errors.append(f"parity_vectors_sha256 must be null when no vectors exist, got {locked_vec!r}")
    elif not isinstance(locked_vec, str) or not HEX64_RE.match(locked_vec) or locked_vec != actual_vec:
        errors.append(f"parity vectors sha256 ({actual_vec}) != sync.lock.json ({locked_vec!r})")

    for e in errors:
        print(e)
    print(f"sync-lock: app={app_ver} vc={vc} errors={len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
