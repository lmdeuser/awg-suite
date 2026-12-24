#!/usr/bin/env python3
"""Unit tests for tools/provision_amnezia_gateway.py."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import provision_amnezia_gateway as prov  # noqa: E402

PRIMARY_S3 = [
    "https://s3.eu-north-1.amazonaws.com/amnezia/",
    "https://storage.googleapis.com/lambda-list/",
    "https://amnzstrg01.blob.core.windows.net/lambda-list/",
    "https://objectstorage.eu-zurich-1.oraclecloud.com/n/zrhfyaq6qxvh/b/lambda-list/o/",
]
FALLBACK_S3 = [
    "https://storage.mwsapis.ru/lambda-list/",
    "https://s3.cloudruserapi.net/lambda-list/",
    "https://188.225.57.22/lambda-list/",
]


def _gen_rsa_pub_pem() -> str:
    priv = subprocess.check_output(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], stderr=subprocess.DEVNULL)
    return subprocess.check_output(["openssl", "pkey", "-pubout"], input=priv, stderr=subprocess.DEVNULL).decode("ascii").strip()


class ProvisionAmneziaGatewayTest(unittest.TestCase):
    prod_pem: str
    sandbox_pem: str
    prod_sha: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.prod_pem = _gen_rsa_pub_pem()
        cls.sandbox_pem = _gen_rsa_pub_pem()
        cls.prod_sha = hashlib.sha256(cls.prod_pem.encode("utf-8")).hexdigest()

    def _make_apk(self, apk_path: Path, pem_mode: str) -> None:
        pems = [self.sandbox_pem, self.prod_pem]
        if pem_mode == "b64":
            encoded = [base64.b64encode(p.encode("utf-8")).decode("ascii") for p in reversed(pems)]
            assert all(item.startswith("LS0tLS1CRUdJTi") for item in encoded)
            pem_blob = b"\x00".join(item.encode("ascii") for item in encoded)
        else:
            pem_blob = b"\x00".join(p.encode("ascii") for p in pems)
        payload = b"\x00".join([
            b"ELF-FAKE", b"http://gw.amnezia.org:80/",
            (", ".join(PRIMARY_S3)).encode("ascii"), (", ".join(FALLBACK_S3)).encode("ascii"), pem_blob, b"END",
        ])
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("lib/arm64-v8a/libAmneziaVPN_arm64-v8a.so", payload)

    def test_extract_prod_config_51110_and_5106_styles(self) -> None:
        with tempfile.TemporaryDirectory(dir="/var/tmp") as td:
            tmp = Path(td)
            for idx, mode in enumerate(("b64", "plain")):
                apk, out = tmp / f"synth-{mode}.apk", tmp / f"out-{idx}.json"
                self._make_apk(apk, mode)
                self.assertEqual(prov.main(["--apk", str(apk), "--skip-apk-sha256", "--pem-sha256", self.prod_sha, "--output", str(out)]), 0)
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
                cfg = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(cfg["gateway_endpoint"], "http://gw.amnezia.org:80/")
                self.assertNotIn("sandbox", cfg)
                self.assertIs(cfg["is_dev_environment"], False)
                self.assertEqual(cfg["request_timeout_msecs"], 6000)
                self.assertEqual(cfg["proxy_request_timeout_msecs"], 6000)
                self.assertEqual(cfg["proxy_storage_timeout_msecs"], 6000)
                self.assertEqual(cfg["proxy_health_timeout_msecs"], 1000)
                self.assertTrue(cfg["public_key_pem"].startswith("-----BEGIN PUBLIC KEY-----"))
                self.assertTrue(cfg["public_key_pem"].endswith("-----END PUBLIC KEY-----"))
                self.assertEqual(cfg["public_key_pem"], self.prod_pem)
                self.assertEqual(cfg["s3_primary_endpoints"], PRIMARY_S3)
                self.assertEqual(cfg["s3_fallback_endpoints"], FALLBACK_S3)
                subprocess.run(["openssl", "pkey", "-pubin", "-noout"], input=cfg["public_key_pem"].encode("utf-8"), check=True)

    def test_rejects_mismatched_apk_and_pem_sha256(self) -> None:
        with tempfile.TemporaryDirectory(dir="/var/tmp") as td:
            tmp = Path(td)
            apk, out = tmp / "synth.apk", tmp / "out.json"
            self._make_apk(apk, "b64")
            with self.assertRaises(RuntimeError):
                prov.main(["--apk", str(apk), "--pem-sha256", self.prod_sha, "--output", str(out)])
            self.assertFalse(out.exists())
            with self.assertRaises(RuntimeError):
                prov.main(["--apk", str(apk), "--skip-apk-sha256", "--output", str(out)])
            self.assertFalse(out.exists())

    def test_atomic_0600_write_and_refuses_repo_path(self) -> None:
        with self.assertRaises(ValueError):
            prov.write_secret_json(prov.ROOT / "tools" / "should-not-write.json", {"gateway_endpoint": "http://gw.amnezia.org:80/"})
        with tempfile.TemporaryDirectory(dir="/var/tmp") as td:
            out = Path(td) / "gateway.json"
            out.write_text("old", encoding="utf-8")
            os.chmod(out, 0o644)
            prov.write_secret_json(out, {"gateway_endpoint": "http://gw.amnezia.org:80/"})
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["gateway_endpoint"], "http://gw.amnezia.org:80/")


if __name__ == "__main__":
    unittest.main()
