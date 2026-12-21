#!/usr/bin/env python3
"""Tests for gate.sh ci stage, per-commit diff-budget, and toolchain-absent skips (M1-000)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
GATE_SH = ROOT / "tools" / "gate.sh"
CI_WF = ROOT / ".forgejo" / "workflows" / "ci.yml"
TEMP_BASE = Path("/var/tmp")
SH_STUBS = ("check_ascii.sh", "test_adb_harness.sh")
PY_STUBS = (
    "layers.py", "test_layers.py", "api_scan.py", "test_ctrl_contract.py",
    "check_zero_telemetry.py", "test_zero_telemetry.py", "ledger_check.py",
    "sync_check.py", "test_sync_check.py", "vendor_manifest.py",
    "test_vendor_manifest.py", "test_templates_and_runlog.py", "vectors.py",
    "test_gate_ci.py", "test_vectors.py",
)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], text=True, capture_output=True, check=True,
    ).stdout.strip()


def make_fixture(base: Path, init_git: bool = True) -> Path:
    repo = base / "repo"
    tools = repo / "tools"
    tools.mkdir(parents=True)
    shutil.copy2(GATE_SH, tools / "gate.sh")
    (tools / "gate.sh").chmod(0o755)
    for name in SH_STUBS:
        p = tools / name
        p.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="ascii")
        p.chmod(0o755)
    for name in PY_STUBS:
        (tools / name).write_text("import sys; sys.exit(0)\n", encoding="ascii")
    (repo / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.22)\n", encoding="ascii")
    ht = tools / "host_tests.sh"
    ht.write_text("#!/usr/bin/env bash\necho 'SHOULD NOT RUN' >&2\nexit 1\n", encoding="ascii")
    ht.chmod(0o755)
    if init_git:
        git(repo, "init", "-q")
        git(repo, "config", "user.name", "ci-test")
        git(repo, "config", "user.email", "ci-test@local")
        git(repo, "add", ".")
        git(repo, "commit", "-q", "-m", "init")
    return repo


class GateCiTest(unittest.TestCase):
    def setUp(self) -> None:
        TEMP_BASE.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="awg-suite-gate-ci-", dir=str(TEMP_BASE)))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_gate(self, repo: Path, *args: str, env_over: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        base_env = {k: v for k, v in os.environ.items() if k not in ("GATE_DIFF_RANGE", "GATE_STRICT")}
        env = {**base_env, "PYTHONDONTWRITEBYTECODE": "1", **(env_over or {})}
        return subprocess.run(
            ["bash", str(repo / "tools" / "gate.sh"), *args],
            text=True, capture_output=True, env=env, check=False,
        )

    def test_ci_stage_runs_static_and_skips_host_tests(self) -> None:
        repo = make_fixture(self.tmp)
        res = self._run_gate(repo, "ci")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("== gate summary (stage ci)", res.stdout)
        self.assertIn("PASS diff-budget", res.stdout)
        self.assertIn("SKIP host-tests (ci stage: no C/C++ toolchain)", res.stdout)
        self.assertNotIn("SHOULD NOT RUN", res.stdout + res.stderr)

    def test_host_stage_skips_host_tests_when_toolchain_absent(self) -> None:
        repo = make_fixture(self.tmp)
        shim = self.tmp / "bin"
        shim.mkdir()
        for tool in ("bash", "git", "awk", "sed", "dirname", "python3", "cat", "rm"):
            found = shutil.which(tool)
            if found:
                (shim / tool).symlink_to(found)
        res = self._run_gate(repo, "host", env_over={"PATH": str(shim)})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("SKIP host-tests (cmake/clang absent)", res.stdout)
        strict = self._run_gate(repo, "host", env_over={"PATH": str(shim), "GATE_STRICT": "1"})
        self.assertEqual(strict.returncode, 1, strict.stdout + strict.stderr)

    def test_ci_diff_budget_per_commit_and_workflows(self) -> None:
        repo = make_fixture(self.tmp)
        (repo / "big.txt").write_text("x\n" * 350, encoding="ascii")
        git(repo, "add", "."); git(repo, "commit", "-q", "-m", "pre-m0-big")
        c1 = git(repo, "rev-parse", "HEAD")
        (repo / "small.txt").write_text("y\n" * 10, encoding="ascii")
        git(repo, "add", "."); git(repo, "commit", "-q", "-m", "small-change")
        wf = repo / ".forgejo" / "workflows" / "ci.yml"
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text("name: ci\n" * 10, encoding="ascii")
        git(repo, "add", "."); git(repo, "commit", "-q", "-m", "small-wf")
        c3 = git(repo, "rev-parse", "HEAD")

        self.assertEqual(self._run_gate(repo, "diff-budget", "ci").returncode, 0)
        self.assertEqual(self._run_gate(repo, "diff-budget", "ci", env_over={"GATE_DIFF_RANGE": f"{c1}..{c3}"}).returncode, 0)

        wf.write_text("name: ci\n" * 320, encoding="ascii")
        git(repo, "add", "."); git(repo, "commit", "-q", "-m", "big-wf")
        self.assertEqual(self._run_gate(repo, "diff-budget", "ci").returncode, 1)

        (repo / "small.txt").write_text("z\n" * 12, encoding="ascii")
        git(repo, "add", "."); git(repo, "commit", "-q", "-m", "tip-small")
        c5 = git(repo, "rev-parse", "HEAD")
        self.assertEqual(self._run_gate(repo, "diff-budget", "ci", env_over={"GATE_DIFF_RANGE": f"{c3}..{c5}"}).returncode, 1)

    def test_full_budget_checks_each_commit_and_pending_changes(self) -> None:
        repo = make_fixture(self.tmp)
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        for i in range(2):
            (repo / f"{i}.txt").write_text("x\n" * 200)
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "within limit")
        for mode in ("full", "host", "device"):
            self.assertEqual(self._run_gate(repo, "diff-budget", mode).returncode, 0)
        (repo / "0.txt").write_text("z\n" * 101)
        self.assertEqual(self._run_gate(repo, "diff-budget", "full").returncode, 1)
        git(repo, "commit", "-qam", "over limit")
        git(repo, "commit", "--allow-empty", "-qm", "small tip")
        self.assertEqual(self._run_gate(repo, "diff-budget", "full").returncode, 1)

    def test_diff_budget_non_git_exits_2(self) -> None:
        repo = make_fixture(self.tmp, init_git=False)
        self.assertEqual(self._run_gate(repo, "diff-budget", "ci").returncode, 2)

    @unittest.skipUnless(CI_WF.is_file(), "PUBLIC-SNAPSHOT:N2 CI workflows removed from the public snapshot")
    def test_ci_workflow_uses_ci_stage_and_range(self) -> None:
        text = CI_WF.read_text(encoding="ascii")
        self.assertIn("tools/gate.sh ci", text)
        self.assertNotIn("android/tools/gate.sh", text)
        self.assertNotIn("--depth=1", text)
        self.assertIn("GATE_DIFF_RANGE", text)
        self.assertIn("git merge-base origin/main HEAD", text)
        self.assertIn("refs/heads/main:refs/remotes/origin/main", text)
        self.assertNotIn("legacy-host", text)

    def test_inherited_gate_diff_range_is_isolated(self) -> None:
        repo = make_fixture(self.tmp)
        with mock.patch.dict(os.environ, {"GATE_DIFF_RANGE": "03b1fb2..HEAD"}):
            res = self._run_gate(repo, "ci")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("PASS diff-budget", res.stdout)
            bad = self._run_gate(repo, "diff-budget", "ci", env_over={"GATE_DIFF_RANGE": "nonexistent..HEAD"})
            self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
