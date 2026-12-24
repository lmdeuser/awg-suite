"""Translate pinned M2-003 JSON inputs to typed host-only test data."""
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])


def load(name):
    data = json.loads((root / (name + "_vectors.json")).read_text())
    if data["ticket"] != "M2-003" or data["schema_version"] != 1:
        raise ValueError(name)
    return data


profile = load("awg_profile")
codec = load("amnezia_codec")["cases"]
print("#pragma once\nnamespace vectors {")
for group, key, extra, default in [
    ("cps_tags", "expr", "decoded_len", 0),
    ("conf_cases", "conf", "version", ""),
]:
    cases = profile[group]
    if not cases or len({c["id"] for c in cases}) != len(cases):
        raise ValueError(group)
    field = "int" if extra == "decoded_len" else "const char*"
    active = [case for case in cases if not case.get("quarantine")]
    if len(active) < 6:
        raise ValueError(f"Missing active {group} cases")
    print(f"inline constexpr struct {{ const char *id, *input; bool ok; {field} expected; }} {group}[] = {{")
    for case in active:
        row = [case["id"], case[key], case["expect_ok"], case.get(extra, default)]
        print("    {" + ", ".join(map(json.dumps, row)) + "},")
    print("};")

if len(codec) != 6:
    raise ValueError("Update the codec test for the new case set")
for case in codec:
    name = case["id"]
    if not name.isascii() or not name.isidentifier():
        raise ValueError(name)
    print("namespace " + name + " {")
    for key, value in case.items():
        if key == "id":
            continue
        if not key.isascii() or not key.isidentifier():
            raise ValueError(key)
        print(f"inline constexpr auto {key} = {json.dumps(value)};")
    print("}")
print("}")
