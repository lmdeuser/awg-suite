#!/usr/bin/env python3
"""Tests for sync_check.py and Home Forge Android workflows (M0-011)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYNC_CHECK = ROOT / "tools" / "sync_check.py"
WORKFLOWS = (
    ROOT / ".forgejo" / "workflows" / "ci.yml",
    ROOT / ".forgejo" / "workflows" / "sync.yml",
)
TEMP_BASE = Path("/var/tmp")


def run_sync(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(SYNC_CHECK), *args],
        text=True,
        capture_output=True,
        check=False,
    )


def make_fixture_repo(base: Path) -> Path:
    repo = base / "repo"
    (repo / "vendor").mkdir(parents=True)
    (repo / "tests" / "parity" / "vectors").mkdir(parents=True)
    shutil.copy2(ROOT / "vendor" / "MANIFEST", repo / "vendor" / "MANIFEST")
    shutil.copy2(ROOT / "VERSION_CODE", repo / "VERSION_CODE")
    lock = json.loads((ROOT / "sync.lock.json").read_text())
    lock["parity_vectors_sha256"] = None
    (repo / "sync.lock.json").write_text(json.dumps(lock))
    return repo


class SyncCheckAndWorkflowTest(unittest.TestCase):
    def test_live_sync_lock_passes_and_prints_pinned_digest(self) -> None:
        res = run_sync()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        vec_res = run_sync("--print-vectors-sha256")
        self.assertEqual(vec_res.returncode, 0, vec_res.stdout + vec_res.stderr)
        self.assertRegex(vec_res.stdout.strip(), r"^[0-9a-f]{64}$")
        self.assertEqual(vec_res.stdout.strip(), json.loads((ROOT / "sync.lock.json").read_text())["parity_vectors_sha256"])

    def test_print_vectors_sha256_and_parity_validation(self) -> None:
        TEMP_BASE.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="awg-suite-sync-", dir=str(TEMP_BASE)))
        try:
            repo = make_fixture_repo(tmp)
            vdir = repo / "tests" / "parity" / "vectors"
            self.assertEqual(run_sync("--root", str(repo), "--print-vectors-sha256").stdout.strip(), "null")

            (vdir / "case1.json").write_text('{"id":"c1"}\n', encoding="ascii")
            h1 = run_sync("--root", str(repo), "--print-vectors-sha256").stdout.strip()
            self.assertRegex(h1, r"^[0-9a-f]{64}$")
            h1_again = run_sync("--root", str(repo), "--print-vectors-sha256").stdout.strip()
            self.assertEqual(h1, h1_again)

            # sync.lock.json still has parity_vectors_sha256: null -> must fail
            bad = run_sync("--root", str(repo))
            self.assertEqual(bad.returncode, 1, bad.stdout)

            lock_path = repo / "sync.lock.json"
            lock = json.loads(lock_path.read_text(encoding="ascii"))
            lock["parity_vectors_sha256"] = h1
            lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="ascii")
            good = run_sync("--root", str(repo))
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)

            (vdir / "case2.json").write_text('{"id":"c2"}\n', encoding="ascii")
            h2 = run_sync("--root", str(repo), "--print-vectors-sha256").stdout.strip()
            self.assertNotEqual(h1, h2)
            stale = run_sync("--root", str(repo))
            self.assertEqual(stale.returncode, 1, stale.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_schema_rejects_bad_semver_sha_or_version_code(self) -> None:
        TEMP_BASE.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="awg-suite-sync-schema-", dir=str(TEMP_BASE)))
        try:
            repo = make_fixture_repo(tmp)
            lock_path = repo / "sync.lock.json"
            base_lock = json.loads(lock_path.read_text(encoding="ascii"))

            def assert_rejected(mutator) -> None:
                data = json.loads(json.dumps(base_lock))
                mutator(data)
                lock_path.write_text(json.dumps(data, indent=2) + "\n", encoding="ascii")
                res = run_sync("--root", str(repo))
                self.assertEqual(res.returncode, 1, f"expected failure: {res.stdout}")

            assert_rejected(lambda d: d.__setitem__("android_app_version", "v0.1"))
            assert_rejected(lambda d: d.__setitem__("version_code", 0))
            assert_rejected(lambda d: d.__setitem__("vendor_manifest_sha256", "0" * 63))
            assert_rejected(lambda d: d["references"]["networkmanager_amneziawg"].__setitem__("commit_sha", "xyz"))
            assert_rejected(lambda d: d["references"]["homegw"].__setitem__("source_manifest_sha256", "bad"))
            assert_rejected(lambda d: d["references"]["homegw"]["files_sha256"].__setitem__("sbin/ru-routes.sh", "bad"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    @unittest.skipUnless(WORKFLOWS[0].is_file(), "PUBLIC-SNAPSHOT:N2 CI workflows removed from the public snapshot")
    def test_forgejo_workflows_match_home_forge_policy(self) -> None:
        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None

        for wf in WORKFLOWS:
            self.assertTrue(wf.is_file(), f"missing workflow: {wf}")
            text = wf.read_text(encoding="utf-8")
            self.assertTrue(text.isascii(), f"non-ASCII in {wf}")
            self.assertIn("runs-on: ci-runner", text, str(wf))
            self.assertIn("*github.com*", text, str(wf))
            self.assertIn('PYTHONDONTWRITEBYTECODE: "1"', text, str(wf))
            self.assertIn("LC_ALL: C", text, str(wf))
            self.assertNotIn("uses:", text, f"third-party action uses: forbidden in {wf}")
            self.assertNotIn("/tmp", text, f"/tmp forbidden in {wf}")
            self.assertNotIn("ccache", text, f"ccache forbidden in {wf}")
            self.assertNotIn("legacy-host", text, f"legacy legacy-host coupling forbidden in {wf}")
            self.assertIn("TMPDIR", text, str(wf))
            if yaml is not None:
                parsed = yaml.safe_load(text)
                self.assertIsInstance(parsed, dict, str(wf))
                self.assertIn("jobs", parsed, str(wf))

        ci_text = WORKFLOWS[0].read_text(encoding="ascii")
        self.assertNotIn("--depth=1", ci_text)
        for needle in ("tools/gate.sh ci", "tools/check_zero_telemetry.py", "tools/test_sync_check.py"):
            self.assertIn(needle, ci_text)

        sync_text = WORKFLOWS[1].read_text(encoding="ascii")
        for needle in ("tools/sync_check.py", "tools/vendor_manifest.py check", "tools/vectors.py check", "ANDROID_SYNC_DISPATCH"):
            self.assertIn(needle, sync_text)
        self.assertNotIn("vec_rc", sync_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
