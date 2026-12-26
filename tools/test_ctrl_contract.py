#!/usr/bin/env python3
"""Contract check for M0-005 ctrl receiver, manifest export policy, and AWGCTRL JSON schema."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "app" / "app" / "src" / "main" / "AndroidManifest.xml"
GRADLE_APP = ROOT / "app" / "app" / "build.gradle.kts"
CTRL_STATUS = ROOT / "app" / "app" / "src" / "main" / "java" / "dev" / "awg" / "suite" / "ctrl" / "CtrlStatus.kt"
CTRL_RECEIVER = ROOT / "app" / "app" / "src" / "main" / "java" / "dev" / "awg" / "suite" / "ctrl" / "AwgCtrlReceiver.kt"

REQUIRED_VPN_STATES = {
    "in_path",
    "bypassed",
    "disabled_by_operator",
    "rolled_back",
    "down",
    "unknown",
}

REQUIRED_STATUS_KEYS = {
    "ok",
    "cmd",
    "tunnel_active",
    "vpn_path_state",
    "split_mode",
    "profile_name",
    "horizon",
    "counts",
    "pinning",
    "dnssec",
    "tether",
    "carrier_ru_allowlist",
}

REQUIRED_HORIZON_KEYS = {"trusted", "standby_home_gateway", "matched_horizon", "reason"}
REQUIRED_COUNT_KEYS = {
    "ru_bypass_v4",
    "vpn_override_v4",
    "direct_domains",
    "vpn_domains",
    "app_rules",
    "split_dns_domains",
    "doh_endpoints_v4",
}


def validate_status_payload(line: str) -> list[str]:
    errs: list[str] = []
    if "\n" in line or "\r" in line:
        errs.append("AWGCTRL payload is not single-line")
        return errs
    try:
        obj = json.loads(line)
    except json.JSONDecodeError as exc:
        errs.append(f"invalid JSON: {exc}")
        return errs
    if not isinstance(obj, dict):
        return ["AWGCTRL JSON root must be an object"]
    missing = REQUIRED_STATUS_KEYS - set(obj.keys())
    if missing:
        errs.append(f"missing top-level keys: {sorted(missing)}")
    if obj.get("vpn_path_state") not in REQUIRED_VPN_STATES:
        errs.append(f"invalid vpn_path_state: {obj.get('vpn_path_state')!r}")
    horizon = obj.get("horizon")
    if not isinstance(horizon, dict) or not REQUIRED_HORIZON_KEYS.issubset(horizon.keys()):
        errs.append("invalid horizon object")
    counts = obj.get("counts")
    if not isinstance(counts, dict) or not REQUIRED_COUNT_KEYS.issubset(counts.keys()):
        errs.append("invalid counts object")
    for secret_key in ("private_key", "preshared_key", "api_key", "header_protection_key"):
        if secret_key in obj:
            errs.append(f"forbidden secret key exposed: {secret_key}")
    return errs


def extract_braced_block(text: str, header_re: str) -> str | None:
    m = re.search(header_re, text)
    if not m:
        return None
    depth = 1
    pos = m.end()
    while pos < len(text) and depth > 0:
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
        pos += 1
    return text[m.end():pos - 1] if depth == 0 else None


def check_gradle_buildtypes(text: str) -> list[str]:
    errs: list[str] = []
    bt = extract_braced_block(text, r"buildTypes\s*\{")
    if bt is None:
        return ["missing buildTypes block in app/app/build.gradle.kts"]
    expected = {
        "debug": "true",
        "asan": "true",
        "hwasan": "true",
        "release": "false",
    }
    for name, want in expected.items():
        if name in {"debug", "release"}:
            header = rf"\b{name}\s*\{{"
        else:
            header = rf'create\("{name}"\)\s*\{{'
        body = extract_braced_block(bt, header)
        if body is None:
            errs.append(f"missing buildType {name}")
            continue
        pm = re.search(r'manifestPlaceholders\["ctrlExported"\]\s*=\s*"(true|false)"', body)
        if not pm:
            errs.append(f"buildType {name} missing manifestPlaceholders[\"ctrlExported\"]")
        elif pm.group(1) != want:
            errs.append(f"buildType {name} ctrlExported={pm.group(1)}, want {want}")
    return errs


def check_built_apks() -> list[str]:
    errs: list[str] = []
    aapt2 = shutil.which("aapt2")
    if not aapt2:
        cand = sorted(Path("/srv/ssd/Android/build-tools").glob("*/aapt2"))
        if cand:
            aapt2 = str(cand[-1])
    if not aapt2:
        return errs
    variants = (
        ("debug", ("app-debug.apk",), "true"),
        ("asan", ("app-asan.apk",), "true"),
        ("hwasan", ("app-hwasan.apk",), "true"),
        ("release", ("app-release.apk", "app-release-unsigned.apk"), "false"),
    )
    scratch = Path(os.environ.get("AWG_SCRATCH") or "/var/tmp")
    roots: list[Path] = []
    if env_root := os.environ.get("AWG_BUILD_ROOT"):
        roots.append(Path(env_root) / "build" / "app" / "outputs" / "apk")
    for cand_root in sorted(scratch.glob("awg-suite-gradle*")):
        roots.append(cand_root / "build" / "app" / "outputs" / "apk")
    roots.append(ROOT / "app" / "app" / "build" / "outputs" / "apk")
    seen_apks: set[Path] = set()
    for variant, names, want_bool in variants:
        apks: list[Path] = []
        for base in roots:
            for n in names:
                p = base / variant / n
                if p.is_file():
                    rp = p.resolve()
                    if rp not in seen_apks:
                        seen_apks.add(rp)
                        apks.append(p)
                    break
        for apk in apks:
            out = subprocess.check_output([aapt2, "dump", "xmltree", str(apk), "--file", "AndroidManifest.xml"], text=True)
            recv_blocks = re.findall(r'E:\s*receiver\b.*?(?=\n\s*E:\s*(?:receiver|service|activity)\b|\Z)', out, re.S)
            matched = [b for b in recv_blocks if "dev.awg.suite.ctrl.AwgCtrlReceiver" in b]
            if not matched:
                errs.append(f"{apk}: AwgCtrlReceiver missing from compiled manifest")
                continue
            exp = re.search(r'android:exported\([^)]*\)=\s*(?:\(type 0x12\)(0x[0-9a-f]+)|(true|false))', matched[0])
            got = None
            if exp:
                if exp.group(2):
                    got = exp.group(2)
                elif exp.group(1) == "0xffffffff":
                    got = "true"
                elif exp.group(1) == "0x0":
                    got = "false"
            if got != want_bool:
                errs.append(f"{apk}: AwgCtrlReceiver exported={got or 'missing'}, want {want_bool}")
    return errs


REQUIRED_ASYNC_SUB_CMDS = {
    "CMD_SUB_REFRESH": "sub-refresh",
    "CMD_SUB_SWITCH": "sub-switch",
    "CMD_SUB_REVOKE": "sub-revoke",
    "CMD_SUB_IMPORT_KEY": "sub-import-key",
    "CMD_SUB_EXPORT_KEY": "sub-export-key",
    "CMD_SUB_NATIVE_CONFIG": "sub-native-config",
    "CMD_SUB_REVOKE_DEVICE": "sub-revoke-device",
}


def check_ctrl_receiver_sub_commands(text: str) -> list[str]:
    errs: list[str] = []
    for const_name, wire in REQUIRED_ASYNC_SUB_CMDS.items():
        if not re.search(rf'\b{const_name}\s*=\s*"{re.escape(wire)}"', text):
            errs.append(f"AwgCtrlReceiver.kt missing {const_name} = \"{wire}\"")
    m = re.search(r"if\s*\(([^)]*)\)\s*\{\s*delegateSubToVpnService\(", text, re.S)
    if not m:
        errs.append("AwgCtrlReceiver.kt missing delegateSubToVpnService dispatch block")
    else:
        cond = m.group(1)
        for const_name in REQUIRED_ASYNC_SUB_CMDS:
            if const_name not in cond:
                errs.append(f"AwgCtrlReceiver.kt does not route {const_name} via delegateSubToVpnService")
    if "private fun delegateSubToVpnService(" not in text:
        errs.append("AwgCtrlReceiver.kt missing private fun delegateSubToVpnService")
    return errs


def run_contract_checks() -> list[str]:

    errors: list[str] = []
    for path in (MANIFEST, GRADLE_APP, CTRL_STATUS, CTRL_RECEIVER):
        if not path.is_file():
            errors.append(f"missing required file: {path.relative_to(ROOT)}")

    if MANIFEST.is_file():
        mtxt = MANIFEST.read_text()
        if "AwgCtrlReceiver" not in mtxt or 'android:exported="${ctrlExported}"' not in mtxt:
            errors.append('AndroidManifest.xml missing AwgCtrlReceiver with android:exported="${ctrlExported}"')
        if "dev.awg.suite.ctrl" not in mtxt:
            errors.append("AndroidManifest.xml missing dev.awg.suite.ctrl action")

    if GRADLE_APP.is_file():
        errors.extend(check_gradle_buildtypes(GRADLE_APP.read_text()))

    if CTRL_STATUS.is_file():
        stxt = CTRL_STATUS.read_text()
        for state in REQUIRED_VPN_STATES:
            if f'"{state}"' not in stxt:
                errors.append(f"CtrlStatus.kt missing VpnPathState wire value {state}")
        for key in REQUIRED_STATUS_KEYS | REQUIRED_HORIZON_KEYS | REQUIRED_COUNT_KEYS:
            if key not in stxt:
                errors.append(f"CtrlStatus.kt missing schema key {key}")

    if CTRL_RECEIVER.is_file():
        rtxt = CTRL_RECEIVER.read_text()
        if '"AWGCTRL"' not in rtxt or "Log.i(" not in rtxt:
            errors.append('AwgCtrlReceiver.kt missing AWGCTRL Log.i call')
        if "dev.awg.suite.ctrl" not in rtxt:
            errors.append("AwgCtrlReceiver.kt missing dev.awg.suite.ctrl action constant")
        for cname, cval in (("CMD_EXPLAIN", "explain"), ("CMD_AUDIT", "audit")):
            if not re.search(rf'\b{cname}\s*=\s*"{re.escape(cval)}"', rtxt):
                errors.append(f'AwgCtrlReceiver.kt missing {cname} = "{cval}"')
        errors.extend(check_ctrl_receiver_sub_commands(rtxt))

    errors.extend(check_built_apks())
    return errors


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--validate-json":
        errs = validate_status_payload(sys.argv[2])
        for e in errs:
            print(f"FAIL: {e}")
        return 1 if errs else 0

    errors = run_contract_checks()
    for e in errors:
        print(f"FAIL: {e}")
    if errors:
        return 1
    print("PASS: M0-005 ctrl contract checks passed")
    return 0


class CtrlContractTest(unittest.TestCase):
    def test_live_ctrl_contract_passes(self) -> None:
        self.assertEqual(run_contract_checks(), [])

    def test_sub_commands_routed_via_delegate_helper(self) -> None:
        self.assertEqual(check_ctrl_receiver_sub_commands(CTRL_RECEIVER.read_text()), [])
        broken = 'const val CMD_SUB_REFRESH = "sub-refresh"\n'
        errs = check_ctrl_receiver_sub_commands(broken)
        self.assertTrue(any("CMD_SUB_IMPORT_KEY" in e for e in errs))


if __name__ == "__main__":
    sys.exit(main())
