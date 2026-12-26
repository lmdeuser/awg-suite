#include "ctrl/explain.hpp"
#include <arpa/inet.h>
#include <cctype>

namespace awgcore::ctrl {
namespace {

std::string clean_domain(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    while (!sv.empty() && sv.back() == '.') {
        sv.remove_suffix(1);
    }
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string match_suffix(std::string_view qname, const std::vector<std::string>& zones) {
    std::string best;
    for (const auto& raw : zones) {
        const std::string z = clean_domain(raw);
        if (z.empty()) {
            continue;
        }
        const bool exact = (qname == z);
        const bool sub = qname.size() > z.size() &&
                         qname.ends_with(z) &&
                         qname[qname.size() - z.size() - 1] == '.';
        if ((exact || sub) && z.size() > best.size()) {
            best = z;
        }
    }
    return best;
}

bool is_internal_dns_ip(std::string_view raw, std::string& canonical) {
    const std::size_t cut = raw.find_first_of("@#");
    const std::string host = clean_domain(cut == std::string_view::npos ? raw : raw.substr(0, cut));
    if (host.empty() || host.size() >= INET6_ADDRSTRLEN) {
        return false;
    }
    char buf[INET6_ADDRSTRLEN]{};
    in_addr a4{};
    if (::inet_pton(AF_INET, host.c_str(), &a4) == 1 &&
        ::inet_ntop(AF_INET, &a4, buf, sizeof(buf))) {
        const std::uint32_t ip = ntohl(a4.s_addr);
        const bool priv = ((ip & 0xFF000000U) == 0x0A000000U) ||
                          ((ip & 0xFFC00000U) == 0x64400000U) ||
                          ((ip & 0xFFF00000U) == 0xAC100000U) ||
                          ((ip & 0xFFFF0000U) == 0xC0A80000U);
        if (!priv) {
            return false;
        }
        canonical = buf;
        return true;
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, host.c_str(), &a6) == 1 &&
        (a6.s6_addr[0] & 0xFEU) == 0xFCU &&
        ::inet_ntop(AF_INET6, &a6, buf, sizeof(buf))) {
        canonical = buf;
        return true;
    }
    return false;
}

const char* dir_str(ports::Direction d) noexcept {
    switch (d) {
        case ports::Direction::Local: return "local";
        case ports::Direction::Direct: return "direct";
        case ports::Direction::Vpn: return "vpn";
        case ports::Direction::Block: return "block";
    }
    return "direct";
}

void json_esc(std::string& out, std::string_view sv) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : sv) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c < 0x20U) {
            out += "\\u00";
            out.push_back(kHex[(c >> 4U) & 0xFU]);
            out.push_back(kHex[c & 0xFU]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('"');
}

void json_str_arr(std::string& out, const std::vector<std::string>& items) {
    out.push_back('[');
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        json_esc(out, items[i]);
    }
    out.push_back(']');
}

}  // namespace

DnsExplainResult explain_dns_domain(const DnsExplainInput& in) {
    DnsExplainResult out;
    const std::string clean = clean_domain(in.domain);
    const std::string mv = match_suffix(clean, in.vpn_domains);
    const std::string md = match_suffix(clean, in.direct_domains);
    const std::string mt = in.ru_tld_bypass_active
        ? match_suffix(clean, {"ru", "su", "xn--p1ai"})
        : std::string{};

    if (!mv.empty() && mv.size() >= md.size()) {
        out.dns_nft_direction = "vpn";
        out.dns_nft_matched_domain = mv;
    } else if (!md.empty()) {
        out.dns_nft_direction = "direct";
        out.dns_nft_matched_domain = md;
    } else if (!mt.empty()) {
        out.dns_nft_direction = "ru_tld";
        out.dns_nft_matched_domain = mt;
    }

    if (in.horizon_trusted && !in.horizon_local_zone.empty()) {
        const std::string hz = clean_domain(in.horizon_local_zone);
        if (!match_suffix(clean, {hz}).empty()) {
            out.zone = "horizon_local";
            out.matched_zone = hz;
            out.egress = "lan";
            out.upstreams = in.horizon_local_dns;
            return out;
        }
    }
    if (const std::string sm = match_suffix(clean, in.horizon_sealed_zones); !sm.empty()) {
        out.zone = "horizon_sealed";
        out.matched_zone = sm;
        out.egress = "local_nxdomain";
        return out;
    }
    if (!in.split_dns_upstreams.empty()) {
        if (const std::string sp = match_suffix(clean, in.split_dns_domains); !sp.empty()) {
            out.zone = "split_dns";
            out.matched_zone = sp;
            out.egress = in.dot_enabled ? "wan_dot" : "wan_plain";
            out.upstreams = in.split_dns_upstreams;
            return out;
        }
    }
    if (in.tunnel_active && !in.tunnel_dns.empty()) {
        std::vector<std::string> internal;
        for (const auto& s : in.tunnel_dns) {
            std::string canonical;
            if (is_internal_dns_ip(s, canonical)) {
                internal.push_back(std::move(canonical));
            }
        }
        if (!internal.empty()) {
            out.zone = "tunnel_internal_dns";
            out.matched_zone = ".";
            out.egress = "vpn_dns";
            out.upstreams = std::move(internal);
            return out;
        }
    }
    if (!in.tunnel_active && in.horizon_trusted &&
        in.horizon_standby_home_gateway && !in.horizon_local_dns.empty()) {
        out.zone = "home_gateway_root";
        out.matched_zone = ".";
        out.egress = "lan";
        out.upstreams = in.horizon_local_dns;
        return out;
    }
    const bool via_vpn = in.tunnel_active && in.default_mode == "vpn";
    out.zone = "root_forward";
    out.matched_zone = ".";
    out.egress = in.dot_enabled
        ? (via_vpn ? "vpn_dot" : "wan_dot")
        : (via_vpn ? "vpn_plain" : "wan_plain");
    out.upstreams = in.root_dot_upstreams;
    return out;
}

PolicyDecisionExplain evaluate_policy_decision(
    std::string_view target,
    const policy::PolicyEngine& engine,
    const DnsExplainInput& dns_ctx,
    std::uint16_t dst_port,
    ports::Proto proto,
    std::int32_t uid) {
    PolicyDecisionExplain out;
    out.target = std::string(target);
    out.tunnel_active = dns_ctx.tunnel_active;
    const std::string clean = clean_domain(target);

    in_addr a4{};
    if (!clean.empty() && clean.size() < INET_ADDRSTRLEN &&
        ::inet_pton(AF_INET, clean.c_str(), &a4) == 1) {
        out.is_ip = true;
        const auto dec = engine.decide({ntohl(a4.s_addr), dst_port, proto, uid});
        out.direction = dir_str(dec.dir);
        out.matched_rule = dec.rule;
        return out;
    }

    DnsExplainInput di = dns_ctx;
    di.domain = clean;
    out.dns = explain_dns_domain(di);
    if (uid >= 0) {
        const auto uid_dec = engine.decide({0xCB007101U, dst_port, proto, uid});
        if (std::string_view(uid_dec.rule) == "app_split") {
            out.direction = dir_str(uid_dec.dir);
            out.matched_rule = uid_dec.rule;
            return out;
        }
    }
    if (out.dns.dns_nft_direction == "vpn") {
        out.direction = "vpn";
        out.matched_rule = "vpn_domains_v4";
        return out;
    }
    if (out.dns.dns_nft_direction == "direct") {
        out.direction = "direct";
        out.matched_rule = "direct_domains_v4";
        return out;
    }
    if (out.dns.dns_nft_direction == "ru_tld") {
        out.direction = "direct";
        out.matched_rule = "ru_tld_domains_v4";
        return out;
    }
    const auto dec = engine.decide({0U, dst_port, proto, uid});
    out.direction = dir_str(dec.dir);
    out.matched_rule = dec.rule;
    return out;
}

std::string render_explain_json(const PolicyDecisionExplain& e) {
    std::string o = "{\"ok\":true,\"cmd\":\"explain\",\"target\":";
    json_esc(o, e.target);
    o += ",\"is_ip\":";
    o += e.is_ip ? "true" : "false";
    o += ",\"tunnel_active\":";
    o += e.tunnel_active ? "true" : "false";
    o += ",\"direction\":";
    json_esc(o, e.direction);
    o += ",\"rule\":";
    json_esc(o, e.matched_rule);
    o += ",\"dns_zone\":";
    json_esc(o, e.dns.zone);
    o += ",\"dns_egress\":";
    json_esc(o, e.dns.egress);
    o.push_back('}');
    return o;
}

std::string render_audit_json(const AuditSnapshot& s) {
    std::vector<std::string> errs = s.errors;
    std::vector<std::string> warns = s.warnings;
    if (s.ru_bypass_enabled && s.ru_intervals_count < 1000U) {
        errs.emplace_back("ru_bypass_v4_below_minimum");
    }
    if (!s.resolver_ok) {
        errs.emplace_back("resolver_unhealthy");
    }
    if (!s.root_key_writable) {
        warns.emplace_back("root_key_not_writable");
    }
    if (s.disable_ipv6 && !s.ipv6_blocked) {
        errs.emplace_back("ipv6_not_blocked");
    }
    if (s.block_client_doh && s.doh_endpoints_count == 0U) {
        warns.emplace_back("doh_endpoints_empty");
    }
    const bool healthy = errs.empty();
    std::string o = "{\"ok\":true,\"cmd\":\"audit\",\"healthy\":";
    o += healthy ? "true" : "false";
    o += ",\"tunnel_active\":";
    o += s.tunnel_active ? "true" : "false";
    o += ",\"checks\":{\"ru_intervals\":";
    o += std::to_string(s.ru_intervals_count);
    o += ",\"doh_endpoints\":";
    o += std::to_string(s.doh_endpoints_count);
    o += ",\"resolver_ok\":";
    o += s.resolver_ok ? "true" : "false";
    o += ",\"root_key_writable\":";
    o += s.root_key_writable ? "true" : "false";
    o += ",\"ipv6_blocked\":";
    o += s.ipv6_blocked ? "true" : "false";
    o += "},\"warnings\":";
    json_str_arr(o, warns);
    o += ",\"errors\":";
    json_str_arr(o, errs);
    o.push_back('}');
    return o;
}

}  // namespace awgcore::ctrl
