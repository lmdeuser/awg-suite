#!/usr/bin/env python3
"""Check T29 coverage and replay the pinned bundle through the ASan app."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import json
from sync_check import compute_vectors_sha256
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "parity" / "vectors"
REQUIRED = {"id", "uid", "qname", "state", "expect", "addrs", "references"}
CANONICAL_RULES = (
    "loopback_or_link_local",
    "horizon_lan_dns",
    "own_upstream_dot",
    "tunnel_internal_dns",
    "local_subnets_v4",
    "app_split",
    "vpn_domains_v4",
    "direct_domains_v4",
    "vpn_override_v4",
    "profile_split_v4",
    "ru_bypass_v4",
    "ru_tld_domains_v4",
    "default_mode_vpn",
    "default_mode_direct",
)
FLOOR_RULES = 20
FLOOR_DOMAIN = 200
FLOOR_HORIZON = 50


def validate(c):
    if not isinstance(c, dict) or REQUIRED - c.keys():
        raise ValueError("missing case fields")
    if c["references"] not in (["laptop"], ["laptop", "gateway"]):
        raise ValueError("invalid reference set")
    if not isinstance(c["id"], str) or not re.fullmatch(r"[a-z0-9-]+", c["id"]):
        raise ValueError("invalid id")
    if not isinstance(c["addrs"], list) or len(c["addrs"]) != 1:
        raise ValueError("expected one IPv4 flow")
    ipaddress.IPv4Address(c["addrs"][0])
    if not isinstance(c["expect"], dict) or c["expect"].get("direction") not in ("vpn", "direct", "local"):
        raise ValueError("invalid direction")
    if c["expect"].get("rule") not in CANONICAL_RULES:
        raise ValueError("invalid rule")
    if type(c.get("quarantine", False)) is not bool or (c.get("quarantine") and not c.get("reason")):
        raise ValueError("unexplained quarantine")
    st = c["state"]
    if not isinstance(st, dict) or st.get("proto") not in ("tcp", "udp") or not 1 <= st.get("port", 0) <= 65535:
        raise ValueError("invalid transport")
    if st.get("default_mode", "vpn") not in ("vpn", "direct"):
        raise ValueError("invalid default mode")
    if type(c["uid"]) is not int or not 0 <= c["uid"] <= 2147483647:
        raise ValueError("invalid uid")
    for field in ("app", "action"):
        if field in st and st[field] not in ("vpn", "direct"):
            raise ValueError("invalid policy direction")
    if not isinstance(c["qname"], str):
        raise ValueError("invalid qname")


def coverage(c):
    state = c["state"]
    domain = bool(c["qname"] and (state.get("domain") or state.get("ru_tld")))
    horizon = bool(state.get("horizon") and "trusted_horizon" in state)
    return domain, horizon


def active_cases():
    for path in sorted(VECTORS.glob("*.json")):
        data = json.loads(path.read_text())
        for case in data if isinstance(data, list) else [data]:
            validate(case)
            if not case.get("quarantine"):
                yield case


def device_replay():
    cmd = [str(ROOT / "tests/adb/lock.sh"), "adb", "-s", "<DEVICE_SERIAL>", "shell",
           "am", "broadcast", "-n", "dev.awg.suite/.ctrl.AwgCtrlReceiver",
           "-a", "dev.awg.suite.ctrl", "--es", "cmd", "policy-self-test"]
    result = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=60)
    match = re.search(r'Broadcast completed: result=29, data="([^"]+)"', result.stdout)
    return match.group(1) if match else "missing T29 result"


def replay():
    if cmd_check():
        return 1
    digest = compute_vectors_sha256(VECTORS)
    if not digest or digest != json.loads((ROOT / "sync.lock.json").read_text())["parity_vectors_sha256"]:
        print("T29: unpinned bundle")
        return 1
    total = sum(1 for _ in active_cases())
    received = device_replay()
    if received != f"{total}/{total}:{digest}":
        print(f"T29: failed or stale device replay (expected {total} cases)")
        return 1
    print(f"T29 PASS {received}")
    return 0


def cmd_check() -> int:
    files = sorted(VECTORS.glob("*.json")) if VECTORS.is_dir() else []
    if not files:
        print("no vectors yet")
        return 2
    errors: list[str] = []
    ids: set[str] = set()
    per_rule: dict[str, int] = {}
    domain = horizon = shared = 0
    for f in files:
        try:
            data = json.loads(f.read_text())
        except json.JSONDecodeError as exc:
            errors.append(f"{f.name}: {exc}")
            continue
        cases = data if isinstance(data, list) else [data]
        for c in cases:
            try:
                validate(c)
            except (TypeError, ValueError) as exc:
                errors.append(f"{f.name}: {exc}")
                continue
            if c["id"] in ids:
                errors.append(f"duplicate id {c['id']}")
            ids.add(c["id"])
            if c.get("quarantine"):
                continue
            rule = c.get("expect", {}).get("rule", "")
            per_rule[rule] = per_rule.get(rule, 0) + 1
            d, h = coverage(c)
            domain += d
            horizon += h
            shared += "gateway" in c["references"]
    if not shared:
        errors.append("missing shared verdicts")
    for rule in CANONICAL_RULES:
        n = per_rule.get(rule, 0)
        if n < FLOOR_RULES:
            errors.append(f"rule {rule}: {n} cases, floor {FLOOR_RULES}")
    for rule, n in sorted(per_rule.items()):
        if rule not in CANONICAL_RULES:
            errors.append(f"unknown rule {rule or '<empty>'}: {n} cases")
    if domain < FLOOR_DOMAIN:
        errors.append(f"domain cases {domain}, floor {FLOOR_DOMAIN}")
    if horizon < FLOOR_HORIZON:
        errors.append(f"horizon cases {horizon}, floor {FLOOR_HORIZON}")
    for e in errors:
        print(e)
    print(f"{len(ids)} case(s), {sum(per_rule.values())} active, {domain} domain, {horizon} horizon, {shared} shared, {len(errors)} problem(s)")
    return 1 if errors else 0


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "check"
    if cmd == "check":
        return cmd_check()
    if cmd == "replay":
        return replay()
    print("Use tests/parity/generate_t29.py to merge both pinned references")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
