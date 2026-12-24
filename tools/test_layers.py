#!/usr/bin/env python3
"""Tests for tools/layers.py: negative violation cases and live core/ tree check."""
from __future__ import annotations
import os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAYERS_SCRIPT = ROOT / "tools" / "layers.py"


def _tmp_base() -> Path:
    base = Path(os.environ.get("TMPDIR") or "/var/tmp")
    base.mkdir(parents=True, exist_ok=True)
    return base


class LayersTest(unittest.TestCase):
    def _run_temp_layers(self, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="awg-suite-test-layers.", dir=_tmp_base()) as td:
            root = Path(td)
            (root / "tools").mkdir(parents=True, exist_ok=True)
            shutil.copy2(LAYERS_SCRIPT, root / "tools" / "layers.py")
            for rel, content in files.items():
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="ascii")
            return subprocess.run(
                [sys.executable, "-B", str(root / "tools" / "layers.py")],
                capture_output=True, text=True, check=False,
            )

    def test_negative_sideways_l1_to_l1(self) -> None:
        res = self._run_temp_layers({
            "core/net/CMakeLists.txt": "target_link_libraries(awg_net PRIVATE awg_awg)\n",
            "core/net/include/net/net.hpp": "#pragma once\n",
            "core/net/src/net.cpp": '#include "awg/awg.hpp"\n',
            "core/awg/CMakeLists.txt": "add_library(awg_awg STATIC src/awg.cpp)\n",
            "core/awg/include/awg/awg.hpp": "#pragma once\n",
            "core/awg/src/awg.cpp": '#include "awg/awg.hpp"\n',
        })
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("L1 links awg (L1)", res.stdout)
        self.assertIn("L1 includes awg (L1)", res.stdout)

    def test_negative_upward_l1_to_l2(self) -> None:
        res = self._run_temp_layers({
            "core/net/CMakeLists.txt": "target_link_libraries(awg_net PRIVATE awg_policy)\n",
            "core/net/src/net.cpp": '#include "policy/policy.hpp"\n',
            "core/policy/CMakeLists.txt": "add_library(awg_policy STATIC src/policy.cpp)\n",
            "core/policy/include/policy/policy.hpp": "#pragma once\n",
            "core/policy/src/policy.cpp": '#include "policy/policy.hpp"\n',
        })
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("L1 links policy (L2)", res.stdout)
        self.assertIn("L1 includes policy (L2)", res.stdout)

    def test_negative_header_includes_vendor(self) -> None:
        res = self._run_temp_layers({
            "core/net/CMakeLists.txt": "add_library(awg_net STATIC src/net.cpp)\n",
            "core/net/include/net/net.hpp": '#pragma once\n#include "vendor/lwip/opt.h"\n',
            "core/net/src/net.cpp": '#include "vendor/lwip/opt.h"\n',
        })
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("header includes vendor/", res.stdout)
        self.assertNotIn("net.cpp: header includes vendor/", res.stdout)

    def test_negative_cross_module_src_include(self) -> None:
        res = self._run_temp_layers({
            "core/net/CMakeLists.txt": "add_library(awg_net STATIC src/net.cpp)\n",
            "core/net/src/priv.hpp": "#pragma once\n",
            "core/net/src/net.cpp": '#include "priv.hpp"\n',
            "core/policy/CMakeLists.txt": "target_link_libraries(awg_policy PRIVATE awg_net)\n",
            "core/policy/src/policy.cpp": '#include "../net/src/priv.hpp"\n',
        })
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("include reaches into another module's src/", res.stdout)

    def test_live_core_tree_passes_all_14_modules(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(LAYERS_SCRIPT)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("14 module(s) checked, 0 violation(s)", res.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
