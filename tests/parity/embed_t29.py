"""Embed the exact pinned offline T29 cases in host and ASan tests only."""
import ipaddress
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import vectors


def network(value):
    if not value:
        return "{}"
    net = ipaddress.IPv4Network(value)
    return "{%dU, %dU}" % (int(net.network_address), int(net.netmask))


def ip(value):
    return str(int(ipaddress.IPv4Address(value))) + "U" if value else "0U"


def emit(c):
    s = c["state"]
    values = [json.dumps(c["id"]), ip(c["addrs"][0]), str(s["port"]), str(c["uid"]),
              json.dumps(s["proto"] == "tcp"), json.dumps(c["qname"])]
    for key in ("tunnel_active", "kill_switch", "bypass_lan", "trusted_horizon", "ru_tld"):
        values.append(json.dumps(s.get(key, False)))
    values.append(json.dumps(s["default_mode"] == "vpn"))
    values.extend(ip(s.get(key)) for key in ("horizon", "wan_dot", "tunnel_dns"))
    values.extend(network(s.get(key)) for key in ("local", "override", "profile", "direct"))
    values += [str(s.get("app_uid", -1)), json.dumps(s.get("app") == "vpn"),
               json.dumps(s.get("domain", "")), json.dumps(s.get("action") == "vpn"),
               "Direction::" + c["expect"]["direction"].capitalize(), json.dumps(c["expect"]["rule"])]
    return "    {" + ", ".join(values) + "},"


digest = vectors.compute_vectors_sha256(vectors.VECTORS)
if not digest or digest != json.loads((vectors.ROOT / "sync.lock.json").read_text())["parity_vectors_sha256"]:
    raise ValueError("T29 digest mismatch")
print('constexpr char digest[] = "' + digest + '";')
print("constexpr Case cases[] = {")
for case in vectors.active_cases():
    print(emit(case))
print("};")
