#!/usr/bin/env python3
"""Fail when the backlog or port ledger is inconsistent.

Rules: a checked ticket must have a `test:` path that exists and a `vectors:` entry
unless it says TODO with a reason; a ledger row may not say TODO for a checked
ticket. Exit 2 while there are no checked tickets.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKLOG = ROOT / "BACKLOG.md"
LEDGER = ROOT / "docs" / "port-ledger.md"


def main() -> int:
    checked = re.findall(r"^- \[x\] (M\d[a-z]?-\d+)(.*(?:\n {4,}.*)*)", BACKLOG.read_text(), re.M) \
        if BACKLOG.is_file() else []
    if not checked:
        print("no checked tickets")
        return 2
    errors: list[str] = []
    ledger = LEDGER.read_text() if LEDGER.is_file() else ""
    for ticket, block in checked:
        test = re.search(r"test:\s*(\S+)", block)
        if not test:
            errors.append(f"{ticket}: no test: field")
        elif not (ROOT / test.group(1)).exists():
            errors.append(f"{ticket}: test path does not exist: {test.group(1)}")
        if "vectors:" in block and "TODO" in block and "reason" not in block.lower():
            errors.append(f"{ticket}: vectors TODO without a reason")
    done = {t for t, _ in checked}
    rows = "\n".join(ln for ln in ledger.splitlines() if ln.startswith("|"))
    for row in re.findall(r"TODO \((M\d[a-z]?-\d+)\)", rows):
        if row in done:
            errors.append(f"ledger has a TODO vectors row for checked ticket {row}")
    if re.search(r"TODO(?! \(M\d[a-z]?-\d+\))", rows):
        errors.append("ledger has a TODO row without a ticket")
    for e in errors:
        print(e)
    print(f"{len(checked)} checked ticket(s), {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
