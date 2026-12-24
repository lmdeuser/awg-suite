#!/usr/bin/env python3
"""Extract official AmneziaVPN production gateway config and optionally push via ADB."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VERSION = "5.1.1.10"
DEFAULT_CACHE_DIR = Path("/srv/ssd/Android/vendor-cache")
DEFAULT_OUTPUT = Path("/var/tmp/awg-prod-gateway.json")
NATIVE_LIBRARY = "lib/arm64-v8a/libAmneziaVPN_arm64-v8a.so"
PROD_GATEWAY_ENDPOINT = "http://gw.amnezia.org:80/"
PROD_S3_PREFIX = "https://s3.eu-north-1.amazonaws.com/amnezia/"
FALLBACK_S3_PREFIX = "https://storage.mwsapis.ru/lambda-list/"
PROD_PEM_SHA256 = "8c470f207d071799be894e5562a171da73400268a195a32106e7fd56fe30bc36"
KNOWN_APK_SHA256 = {
    "5.1.1.10": "35a7f15db595db2c4a5adb67a5dfd9f0c5a3a84feb55c53df8feaf57139066a9",
    "5.1.0.6": "27a937655e0c50a90e0dba1316244914f95a361185cbf446d0e897424a64059d",
}
PLAIN_PEM_RE = re.compile(rb"-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END PUBLIC KEY-----")
B64_PEM_RE = re.compile(rb"LS0tLS1CRUdJTi[A-Za-z0-9+/=]+")
ADB_REMOTE_TMP = "/data/local/tmp/awg-prod-gateway.json"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_apk(version: str, dest: Path) -> None:
    name = f"AmneziaVPN_{version}_android11+_arm64-v8a.apk"
    url = f"https://github.com/amnezia-vpn/amnezia-client/releases/download/{version}/{name}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.part")
    try:
        urllib.request.urlretrieve(url, tmp)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _extract_c_string(data: bytes, marker: bytes) -> str:
    idx = data.find(marker)
    if idx == -1:
        raise RuntimeError(f"Missing expected marker in native library: {marker!r}")
    end = data.find(b"\x00", idx)
    return (data[idx:] if end == -1 else data[idx:end]).decode("utf-8")


def _parse_url_list(csv_text: str) -> list[str]:
    urls = [item.strip() for item in csv_text.split(",") if item.strip()]
    if not urls or not all(u.startswith(("https://", "http://")) for u in urls):
        raise RuntimeError(f"Invalid S3 endpoint list: {csv_text!r}")
    return urls


def _find_pems(data: bytes) -> list[str]:
    found, seen = [], set()
    for match in PLAIN_PEM_RE.finditer(data):
        pem = match.group().decode("ascii").replace("\r\n", "\n")
        if pem not in seen:
            seen.add(pem)
            found.append(pem)
    for match in B64_PEM_RE.finditer(data):
        try:
            pem = base64.b64decode(match.group(), validate=True).decode("utf-8").replace("\r\n", "\n").strip()
        except (ValueError, UnicodeDecodeError):
            continue
        if pem.startswith("-----BEGIN PUBLIC KEY-----") and pem.endswith("-----END PUBLIC KEY-----") and pem not in seen:
            seen.add(pem)
            found.append(pem)
    return found


def extract_gateway_config(
    apk_path: Path, *, version: str = DEFAULT_VERSION, skip_apk_sha256: bool = False, expected_pem_sha256: str = PROD_PEM_SHA256
) -> dict[str, object]:
    if not apk_path.is_file():
        _download_apk(version, apk_path)
    if not skip_apk_sha256:
        expected_apk = KNOWN_APK_SHA256.get(version)
        if expected_apk is None:
            raise RuntimeError(f"Unknown APK version {version!r}; pass --skip-apk-sha256 to override")
        actual_apk = _sha256_file(apk_path)
        if actual_apk != expected_apk:
            raise RuntimeError(f"APK SHA-256 mismatch: expected {expected_apk}, got {actual_apk}")
    with zipfile.ZipFile(apk_path) as archive:
        data = archive.read(NATIVE_LIBRARY)
    gateway = _extract_c_string(data, PROD_GATEWAY_ENDPOINT.encode("ascii"))
    if gateway != PROD_GATEWAY_ENDPOINT:
        raise RuntimeError(f"Unexpected gateway endpoint: {gateway!r}")
    primary_s3 = _parse_url_list(_extract_c_string(data, PROD_S3_PREFIX.encode("ascii")))
    fallback_s3 = _parse_url_list(_extract_c_string(data, FALLBACK_S3_PREFIX.encode("ascii")))
    matches = [p for p in _find_pems(data) if hashlib.sha256(p.encode("utf-8")).hexdigest() == expected_pem_sha256]
    if len(matches) != 1:
        raise RuntimeError(f"Expected 1 PEM matching SHA-256 {expected_pem_sha256}, found {len(matches)}")
    pem = matches[0]
    subprocess.run(["openssl", "pkey", "-pubin", "-noout"], input=pem.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
    return {
        "gateway_endpoint": gateway,
        "public_key_pem": pem,
        "s3_primary_endpoints": primary_s3,
        "s3_fallback_endpoints": fallback_s3,
        "is_dev_environment": False,
        "request_timeout_msecs": 6000,
        "proxy_request_timeout_msecs": 6000,
        "proxy_storage_timeout_msecs": 6000,
        "proxy_health_timeout_msecs": 1000,
    }


def write_secret_json(destination: Path, config: dict[str, object]) -> None:
    resolved = destination.resolve()
    if resolved == ROOT or ROOT in resolved.parents:
        raise ValueError(f"Refusing to write gateway config inside repository tree: {resolved}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(config, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, destination)


def push_adb(output_path: Path) -> str:
    lock = str(ROOT / "tests" / "adb" / "lock.sh")
    subprocess.run([lock, "adb", "push", str(output_path), ADB_REMOTE_TMP], check=True)
    try:
        subprocess.run([lock, "adb", "shell", "run-as", "dev.awg.suite", "mkdir", "-p", "files/ipc"], check=True)
        subprocess.run([lock, "adb", "shell", "run-as", "dev.awg.suite", "cp", ADB_REMOTE_TMP, "files/ipc/gateway-config.json"], check=True)
        subprocess.run([lock, "adb", "shell", "run-as", "dev.awg.suite", "chmod", "600", "files/ipc/gateway-config.json"], check=True)
        res = subprocess.run([lock, "adb", "shell", "run-as", "dev.awg.suite", "ls", "-l", "files/ipc/gateway-config.json"], check=True, capture_output=True, text=True)
        return res.stdout.strip()
    finally:
        subprocess.run([lock, "adb", "shell", "rm", "-f", ADB_REMOTE_TMP], check=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision official AmneziaVPN production gateway config")
    parser.add_argument("--version", default=DEFAULT_VERSION)
    parser.add_argument("--apk", type=Path, default=None)
    parser.add_argument("--skip-apk-sha256", action="store_true")
    parser.add_argument("--pem-sha256", default=PROD_PEM_SHA256)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--push-adb", action="store_true")
    args = parser.parse_args(argv)
    apk_path = args.apk or (DEFAULT_CACHE_DIR / f"AmneziaVPN_{args.version}_android11+_arm64-v8a.apk")
    config = extract_gateway_config(apk_path, version=args.version, skip_apk_sha256=args.skip_apk_sha256, expected_pem_sha256=args.pem_sha256)
    write_secret_json(args.output, config)
    pem_sha = hashlib.sha256(str(config["public_key_pem"]).encode("utf-8")).hexdigest()
    print(f"Wrote {args.output} ({args.output.stat().st_size} bytes, pem_sha256={pem_sha})")
    if args.push_adb:
        print(f"ADB verified: {push_adb(args.output)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
