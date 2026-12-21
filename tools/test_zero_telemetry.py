#!/usr/bin/env python3
"""Unit tests for zero-telemetry static and dependency scanner (M0-010)."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECK_SCRIPT = ROOT / "tools" / "check_zero_telemetry.py"
BANNED_FILE = ROOT / "tools" / "banned_sdks.txt"
TEMP_BASE = Path("/var/tmp")


def run_check(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CHECK_SCRIPT), *args],
        text=True,
        capture_output=True,
        check=False,
    )


class ZeroTelemetryTest(unittest.TestCase):
    def test_live_tree_is_clean(self) -> None:
        self.assertTrue(CHECK_SCRIPT.is_file(), f"missing {CHECK_SCRIPT}")
        self.assertTrue(BANNED_FILE.is_file(), f"missing {BANNED_FILE}")
        res = run_check("--root", str(ROOT))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_detects_banned_sdks_in_build_and_sources(self) -> None:
        TEMP_BASE.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="awg-suite-zt-", dir=str(TEMP_BASE)))
        try:
            app_dir = tmp / "app" / "app" / "src" / "main" / "java" / "dev" / "awg" / "suite"
            app_dir.mkdir(parents=True)
            kts = tmp / "app" / "app" / "build.gradle.kts"
            kts.write_text('dependencies { implementation("junit:junit:4.13.2") }\n', encoding="ascii")
            kt = app_dir / "Clean.kt"
            kt.write_text("package dev.awg.suite\nclass Clean\n", encoding="ascii")

            self.assertEqual(run_check("--root", str(tmp), "--banned-file", str(BANNED_FILE)).returncode, 0)

            for hit in (
                'implementation("com.google.android.gms:play-services-location:21.0.0")',
                'implementation("com.google.firebase:firebase-analytics:22.0.0")',
                'implementation("io.sentry:sentry-android:7.0.0")',
                'implementation("androidx.security:security-crypto:1.1.0")',
            ):
                kts.write_text(f"dependencies {{\n    {hit}\n}}\n", encoding="ascii")
                res = run_check("--root", str(tmp), "--banned-file", str(BANNED_FILE))
                self.assertEqual(res.returncode, 1, f"expected failure for {hit}: {res.stdout}")

            kts.write_text('dependencies { implementation("junit:junit:4.13.2") }\n', encoding="ascii")
            kt.write_text(
                "package dev.awg.suite\nimport androidx.security.crypto.EncryptedFile\n",
                encoding="ascii",
            )
            res = run_check("--root", str(tmp), "--banned-file", str(BANNED_FILE))
            self.assertEqual(res.returncode, 1, res.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_detects_banned_coordinate_in_deps_file(self) -> None:
        TEMP_BASE.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="awg-suite-zt-deps-", dir=str(TEMP_BASE)))
        try:
            (tmp / "app").mkdir()
            clean_deps = tmp / "deps-clean.txt"
            clean_deps.write_text("junit:junit:4.13.2\norg.hamcrest:hamcrest-core:1.3\n", encoding="ascii")
            res_clean = run_check("--root", str(tmp), "--banned-file", str(BANNED_FILE), "--deps-file", str(clean_deps))
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)

            bad_deps = tmp / "deps-bad.txt"
            bad_deps.write_text("junit:junit:4.13.2\ncom.google.android.gms:play-services-base:18.0.0\n", encoding="ascii")
            res_bad = run_check("--root", str(tmp), "--banned-file", str(BANNED_FILE), "--deps-file", str(bad_deps))
            self.assertEqual(res_bad.returncode, 1, res_bad.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
