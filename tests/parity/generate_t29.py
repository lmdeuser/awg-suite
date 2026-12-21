"""Offline T29 generator. Use unpacked sync.lock.json sources, never live DNS."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]


def verify(root, ref):
    for name, digest in ref["files_sha256"].items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"reference hash mismatch: {name}")


def inputs(i):
    addr = f"10.20.{i}.1"
    subnet = f"10.20.{i}.0/24"
    port = 53 if i % 2 else 853
    proto = "udp" if i % 3 else "tcp"
    yield f"127.0.{i}.1", dict(local="127.0.0.0/8")
    yield f"169.254.{i}.1", {}
    for p in (53, 853):
        yield addr, dict(horizon=addr, trusted_horizon=True, port=p, proto=proto, local=subnet)
    yield addr, dict(horizon=addr, trusted_horizon=False, port=port, tunnel_dns=addr)
    yield addr, dict(horizon=addr, trusted_horizon=True, port=443, local=subnet)
    yield addr, dict(wan_dot=addr, port=853, tunnel_dns=addr)
    yield addr, dict(tunnel_dns=addr, port=port, proto=proto, local=subnet)
    yield addr, dict(local=subnet, app="vpn", app_uid=10000+i)
    yield addr, dict(app="vpn" if i % 2 else "direct", app_uid=10000+i, override=subnet)
    yield addr, dict(override=subnet, profile=subnet, direct=subnet)
    yield addr, dict(profile=subnet, direct=subnet, default_mode="direct" if i % 2 else "vpn")
    yield addr, dict(direct=subnet)
    yield addr, dict(default_mode="direct")
    yield addr, dict(tunnel_active=False, kill_switch=bool(i % 2))
    yield addr, dict(app_uid=10001+i, app="direct", local=subnet, bypass_lan=False)
    for action in ("direct", "vpn"):
        for prefix in ("", "child.", "deep.child."):
            domain = f"case-{i}.example.org"
            yield f"8.8.{i}.1", dict(qname=prefix + domain, domain=domain, action=action)
    for first in ("8.8", "9.9", "104.16", "172.64"):
        yield f"{first}.{i}.2", dict(qname=f"case-{i}.ru", ru_tld=True)
    yield f"8.8.{i}.2", dict(qname=f"case-{i}.ru.example.org", ru_tld=True)


def laptop(c, nft, audit, dns):
    s, ip = c["state"], c["addrs"][0]
    cfg = nft.NftStateConfig(default_mode=s["default_mode"], tunnel_active=s["tunnel_active"],
                             kill_switch=s["kill_switch"], bypass_lan=s["bypass_lan"])
    for key, field in (("local", "local_subnets_v4"), ("override", "vpn_override_v4"),
                       ("profile", "profile_split_v4"), ("direct", "ru_bypass_v4"),
                       ("wan_dot", "wan_dot_upstreams_v4"), ("tunnel_dns", "tunnel_dns_v4")):
        if key in s:
            getattr(cfg, field).append(s[key])
    if s.get("trusted_horizon"):
        cfg.trusted_lan_dns_v4.append(s["horizon"])
    if s.get("app_uid") == c["uid"]:
        cfg.app_cgroups.append(nft.ResolvedAppCgroup(s["app"], "fixture.scope", 1))
    trie = dns.SuffixTrie()
    if "domain" in s:
        trie.insert(s["domain"], s["action"])
    if s.get("ru_tld"):
        trie.insert("ru", "ru_tld")
        cfg.ru_tld_bypass_active = True
    hit = trie.match(c["qname"])
    if hit == "ru_tld" and (not dns._is_public_ru_tld_ipv4(ip) or dns._is_shared_cdn_ip(4, ip)):
        hit = None
    if hit:
        getattr(cfg, hit + "_domains_v4").append((ip, 300))
    decision = audit.evaluate_policy_decision(ip, nft_cfg=cfg)
    rule = decision["matched_rule"]
    if rule == "loopback_or_link_local":
        return "local", rule
    # audit.py only accepts an IP. Read the actual output_mark chain for
    # port- and application-specific verdicts absent from that interface.
    chain = nft.render_ruleset(cfg).split("chain output_mark {", 1)[1].split("\n    }", 1)[0]
    for line in chain.splitlines():
        if s["proto"] in ("tcp", "udp") and s["port"] in (53, 853):
            if f"ip daddr {ip} meta l4proto" in line:
                if line.strip().endswith("} return"):
                    return "direct", "horizon_lan_dns"
                if f"meta mark set 0x{nft.MARK_VPN:x}" in line:
                    return "vpn", "tunnel_internal_dns"
            if ("@wan_dot_upstreams_v4 tcp dport 853" in line and s["proto"] == "tcp"
                    and s["port"] == 853 and ip in cfg.wan_dot_upstreams_v4):
                return "direct", "own_upstream_dot"
        if "@local_subnets_v4 return" in line and rule == "local_subnets_v4":
            # Unmarked LAN delivery uses Android's direct path (SPEC 7.2.5).
            return "direct", rule
        if 'socket cgroupv2 level 1 "fixture.scope"' in line:
            return ("direct" if f"0x{nft.MARK_DIRECT:x}" in line else "vpn"), "app_split"
    return decision["direction"], rule


def gateway(c, vpn, dns):
    s, ip = c["state"], c["addrs"][0]
    if "domain" in s and c["qname"] == s["domain"]:
        name = dns._normalize_split_domain(c["qname"])
        entries = vpn._entries(f"{s['action']} {s['domain']}".encode())
        for direction, target in entries:
            if target == name:
                return direction, direction + "_domains_v4"
        raise ValueError("gateway did not parse domain")
    if "direct" in s and "profile" not in s:
        networks = vpn._custom_networks(f"direct {s['direct']}".encode())
        if any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in networks):
            return "direct", "ru_bypass_v4"
        raise ValueError("gateway did not parse CIDR")
    return None


def main():
    parser = argparse.ArgumentParser()
    for arg in ("laptop", "gateway", "out"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    refs = json.loads((ROOT / "sync.lock.json").read_text())["references"]
    verify(args.laptop, refs["networkmanager_amneziawg"])
    verify(args.gateway, refs["homegw"])
    sys.path[:0] = [str(args.laptop / "src"), str(args.gateway / "webui/backend")]
    from policyd import audit, nftables_mgr
    sys.path.insert(0, str(args.laptop / "src/unbound"))
    import awg_dns_nft
    from homegw_ui import vpn_policy
    from homegw_ui.writers import dns

    args.out.mkdir(exist_ok=True)
    for start in (1, 11):
        cases = []
        for i in range(start, start + 10):
            for j, (ip, fields) in enumerate(inputs(i)):
                state = dict(port=443, proto="tcp", tunnel_active=True, kill_switch=False,
                             bypass_lan=True, default_mode="vpn")
                qname = fields.pop("qname", "")
                state.update(fields)
                case = dict(id=f"m3-{i:02}-{j:02}", uid=10000+i, qname=qname, addrs=[ip],
                            state=state, references=["laptop"])
                result = laptop(case, nftables_mgr, audit, awg_dns_nft)
                case["expect"] = dict(zip(("direction", "rule"), result))
                shared = gateway(case, vpn_policy, dns)
                if shared:
                    case["references"].append("gateway")
                    if shared != result:
                        case.update(quarantine=True, reason=f"gateway returned {shared}")
                cases.append(json.dumps(case, separators=(",", ":")))
        (args.out / f"m3-{start:02}.json").write_text("[\n" + ",\n".join(cases) + "\n]\n")


if __name__ == "__main__":
    main()
