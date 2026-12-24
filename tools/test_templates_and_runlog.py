#!/usr/bin/env python3
"""Tests for M0-009: templates, NOTES.md runlog parsing, and ADB lock discipline."""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = ROOT / "templates"
NOTES_PATH = ROOT / "NOTES.md"
ADB_DIR = ROOT / "tests" / "adb"

TEMPLATE_NAMES = (
    "runlog-entry.md",
    "review-checklist.md",
    "ticket.md",
    "pr-note.md",
    "adr.md",
)

REQUIRED_TEMPLATE_TOKENS = (
    "GATE_STRICT=1",
    "tests/adb/lock.sh",
    "network-trust",
    "active-network",
    "<= 300",
    "zero-telemetry",
)

RUNLOG_BASE_FIELDS = (
    "- tree:",
    "- files:",
    "- gate:",
    "- device serial:",
    "- verdict:",
)


class TemplatesAndRunlogTest(unittest.TestCase):
    def test_templates_exist_and_ascii(self) -> None:
        for name in TEMPLATE_NAMES:
            path = TEMPLATES_DIR / name
            self.assertTrue(path.is_file(), f"missing template: {name}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.isascii(), f"non-ASCII in template: {name}")

    def test_operational_templates_have_required_contract_fields(self) -> None:
        for name in ("runlog-entry.md", "review-checklist.md", "ticket.md", "pr-note.md"):
            text = (TEMPLATES_DIR / name).read_text(encoding="ascii")
            for tok in REQUIRED_TEMPLATE_TOKENS:
                self.assertIn(tok, text, f"{name} missing required token: {tok}")

    def test_adr_template_structure(self) -> None:
        text = (TEMPLATES_DIR / "adr.md").read_text(encoding="ascii")
        for heading in ("Status:", "Date:", "## Context", "## Decision", "## Consequences"):
            self.assertIn(heading, text)

    @unittest.skipUnless(NOTES_PATH.is_file(), "PUBLIC-SNAPSHOT:N1 NOTES.md removed from the public snapshot")
    def test_notes_entries_parse_cleanly(self) -> None:
        self.assertTrue(NOTES_PATH.is_file(), "missing NOTES.md")
        text = NOTES_PATH.read_text(encoding="ascii")
        matches = list(re.finditer(
            r"^## (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) (\S+) (\S+)\s*$",
            text,
            re.M,
        ))
        self.assertGreater(len(matches), 0, "no runlog entries found in NOTES.md")
        for idx, m in enumerate(matches):
            start = m.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            body = text[start:end]
            entry_id = f"{m.group(1)} {m.group(2)}"
            for field in RUNLOG_BASE_FIELDS:
                self.assertIn(field, body, f"NOTES.md entry {entry_id} missing {field}")
            if m.group(2) != "M0-001" and m.group(2).startswith("M"):
                self.assertIn("- t29:", body, f"{entry_id} missing - t29:")
                self.assertIn("- asan:", body, f"{entry_id} missing - asan:")
            if m.group(2) >= "M0-009" and m.group(2).startswith("M"):
                self.assertIn("- network-trust:", body, f"{entry_id} missing - network-trust:")
                self.assertIn("- active-network:", body, f"{entry_id} missing - active-network:")

    def test_adb_scripts_use_lock_only(self) -> None:
        scripts = sorted(p for p in ADB_DIR.glob("*.sh") if p.name != "lock.sh")
        self.assertGreater(len(scripts), 0, "no ADB test scripts found")
        violations: list[str] = []
        for script in scripts:
            for lineno, raw in enumerate(script.read_text(encoding="ascii").splitlines(), 1):
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                if re.search(r"(?<![A-Za-z0-9_./-])adb\s+", line):
                    if "$ADB_LOCK" not in line and "lock.sh" not in line:
                        violations.append(f"{script.name}:{lineno}: {line}")
        self.assertEqual(violations, [], f"bare adb invocations found: {violations}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
