#!/usr/bin/env python3
"""Unit tests for tools/vendor_manifest.py (M0-001)."""
from __future__ import annotations

import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_vendor_quirc as quirc
import vendor_manifest as vm  # noqa: E402

SHA = "a" * 64
GOOD = f"zlib 1.3.1 https://example.org/zlib-1.3.1.tar.gz {SHA} - BSD-3-Clause test\n"


class ParseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="awg-suite-vmtest.")
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_quirc_rejects_unrecognized_and_linked_stages(self):
        stage = self.root / "host-test"
        stage.mkdir()
        (stage / "unrelated").write_text("keep")
        with self.assertRaises(RuntimeError):
            quirc.stage_ready(stage, "test", False)
        self.assertEqual((stage / "unrelated").read_text(), "keep")
        alias = self.root / "alias"
        alias.symlink_to(stage)
        with self.assertRaises(RuntimeError):
            quirc.stage_ready(alias, "test", False)
        self.assertFalse(quirc.stage_ready(self.root / "missing", "test", False))

    def errors(self, text: str) -> list[str]:
        return vm.check_text(text, self.root)[1]

    def test_valid_line_and_comments(self) -> None:
        entries, errs = vm.check_text("# header\n\n" + GOOD, self.root)
        self.assertEqual(errs, [])
        self.assertEqual(entries[0].name, "zlib")
        self.assertEqual(entries[0].patches, [])

    def test_bad_sha(self) -> None:
        self.assertTrue(self.errors(GOOD.replace(SHA, "abc")))

    def test_uppercase_sha(self) -> None:
        self.assertTrue(self.errors(GOOD.replace(SHA, "A" * 64)))

    def test_plain_http_rejected(self) -> None:
        self.assertTrue(self.errors(GOOD.replace("https://", "http://")))

    def test_column_count(self) -> None:
        self.assertTrue(self.errors("zlib 1.3.1 https://example.org/x\n"))

    def test_duplicate_name(self) -> None:
        self.assertTrue(any("duplicate" in e for e in self.errors(GOOD + GOOD)))

    def test_missing_patch(self) -> None:
        line = GOOD.replace(" - ", " vendor/patches/zlib/0001-x.patch ")
        self.assertTrue(any("patch" in e for e in self.errors(line)))

    def test_present_patch(self) -> None:
        p = self.root / "vendor" / "patches" / "zlib" / "0001-x.patch"
        p.parent.mkdir(parents=True)
        p.write_text("--- a\n+++ b\n", encoding="ascii")
        line = GOOD.replace(" - ", " vendor/patches/zlib/0001-x.patch ")
        self.assertEqual(self.errors(line), [])

    def test_gpl_rejected(self) -> None:
        self.assertTrue(any("license" in e for e in self.errors(GOOD.replace("BSD-3-Clause", "GPL-3.0"))))

    def test_copyleft_only_by_name(self) -> None:
        gpl = GOOD.replace("BSD-3-Clause", "GPL-3.0-only")
        self.assertEqual(self.errors(gpl.replace("zlib ", "libagw ", 1)), [])
        self.assertTrue(self.errors(gpl))

    def test_bad_name(self) -> None:
        self.assertTrue(self.errors(GOOD.replace("zlib ", "Zlib/x ", 1)))


class FetchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="awg-suite-vmtest.")
        self.cache = Path(self.tmp.name) / "cache"
        self.payload = b"tarball-bytes"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def entry(self, sha: str) -> vm.Entry:
        return vm.Entry("zlib", "1.3.1", "https://example.org/zlib-1.3.1.tar.gz", sha, [], "BSD-3-Clause", "t")

    def opener(self, _url: str, timeout: int = 0) -> io.BytesIO:
        return io.BytesIO(self.payload)

    def test_fetch_ok_lands_in_cache(self) -> None:
        sha = hashlib.sha256(self.payload).hexdigest()
        out = vm.fetch(self.entry(sha), self.cache, opener=self.opener)
        self.assertEqual(out.read_bytes(), self.payload)
        self.assertEqual(out.parent, self.cache)

    def test_fetch_mismatch_leaves_nothing(self) -> None:
        with self.assertRaises(vm.ManifestError):
            vm.fetch(self.entry("b" * 64), self.cache, opener=self.opener)
        self.assertFalse(any(self.cache.glob("*")) if self.cache.exists() else False)

    def test_fetch_cached_is_reverified(self) -> None:
        sha = hashlib.sha256(self.payload).hexdigest()
        out = vm.fetch(self.entry(sha), self.cache, opener=self.opener)
        out.write_bytes(b"tampered")
        with self.assertRaises(vm.ManifestError):
            vm.fetch(self.entry(sha), self.cache, opener=self.opener)


if __name__ == "__main__":
    unittest.main()
