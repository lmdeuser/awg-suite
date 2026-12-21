#include "resolver/forward.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstring>

namespace awgcore::resolver {
namespace {
constexpr std::array<std::string_view, 4> kDefaultRootDot{{
    "1.1.1.1@853#cloudflare-dns.com", "1.0.0.1@853#cloudflare-dns.com",
    "9.9.9.9@853#dns.quad9.net", "149.112.112.112@853#dns.quad9.net"}};
bool is_ws(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
std::string_view trim_sv(std::string_view s) noexcept {
    while (!s.empty() && is_ws(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_ws(s.back())) s.remove_suffix(1);
    return s;
}
std::string_view strip_addr_meta(std::string_view raw) noexcept {
    raw = trim_sv(raw.substr(0, raw.find('#'))); raw = trim_sv(raw.substr(0, raw.find('@')));
    if (raw.size() > 2 && raw.front() == '[' && raw.back() == ']') { raw.remove_prefix(1); raw.remove_suffix(1); }
    return raw;
}
struct ParsedIp { int family{0}; std::uint32_t v4{0}; std::array<std::uint8_t, 16> v6{}; std::string canonical; };
std::optional<ParsedIp> parse_ip_raw(std::string_view s, bool allow_v4 = true) {
    if (s.empty() || s.size() >= INET6_ADDRSTRLEN) return std::nullopt;
    std::string buf(s); ParsedIp out; in_addr a4{}; in6_addr a6{}; char txt[INET6_ADDRSTRLEN]{};
    if (allow_v4 && inet_pton(AF_INET, buf.c_str(), &a4) == 1 && inet_ntop(AF_INET, &a4, txt, sizeof(txt))) {
        out.family = AF_INET; out.v4 = ntohl(a4.s_addr); out.canonical = txt; return out;
    }
    if (inet_pton(AF_INET6, buf.c_str(), &a6) == 1 && inet_ntop(AF_INET6, &a6, txt, sizeof(txt))) {
        out.family = AF_INET6; std::memcpy(out.v6.data(), a6.s6_addr, 16); out.canonical = txt; return out;
    }
    return std::nullopt;
}
bool is_routable_upstream(const ParsedIp& p) noexcept {
    if (p.family == AF_INET) { const std::uint32_t u = p.v4;
        return (u >> 24) != 0U && (u & 0xFF000000U) != 0x7F000000U && (u & 0xFFFF0000U) != 0xA9FE0000U && (u & 0xF0000000U) != 0xE0000000U && (u & 0xF0000000U) != 0xF0000000U; }
    bool z15 = true; for (std::size_t i = 0; i < 15; ++i) z15 &= (p.v6[i] == 0);
    return !(z15 && (p.v6[15] == 0 || p.v6[15] == 1)) && !(p.v6[0] == 0xFE && (p.v6[1] & 0xC0U) == 0x80U) && p.v6[0] != 0xFF;
}
std::optional<std::string> normalize_sni(std::string_view raw) {
    raw = trim_sv(raw);
    if (raw.empty() || raw.size() > 253 || (raw.size() >= 2 && raw.ends_with(".."))) return std::nullopt;
    if (raw.back() == '.') raw.remove_suffix(1);
    if (raw.empty() || parse_ip_raw(raw).has_value()) return std::nullopt;
    std::string out; out.reserve(raw.size()); std::size_t labels = 0, pos = 0;
    while (pos <= raw.size()) {
        const std::size_t dot = raw.find('.', pos), end = (dot == std::string_view::npos) ? raw.size() : dot, len = end - pos;
        if (len == 0 || len > 63 || raw[pos] == '-' || raw[end - 1] == '-') return std::nullopt;
        if (!out.empty()) out.push_back('.');
        for (std::size_t i = pos; i < end; ++i) {
            char c = (raw[i] >= 'A' && raw[i] <= 'Z') ? char(raw[i] + ('a' - 'A')) : raw[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return std::nullopt;
            out.push_back(c);
        }
        ++labels; if (dot == std::string_view::npos) break; pos = dot + 1;
    }
    if (labels < 2) return std::nullopt;
    const char tld0 = out[out.rfind('.') + 1];
    return (tld0 >= 'a' && tld0 <= 'z') ? std::optional<std::string>(std::move(out)) : std::nullopt;
}
std::string clean_zone(std::string_view z) {
    z = trim_sv(z); while (!z.empty() && z.back() == '.') z.remove_suffix(1); return std::string(z);
}
void append_ups_zone(std::string& out, std::string_view name, bool fwd_first,
                     const std::vector<std::string>& raw_ups, bool dot_enabled) {
    std::vector<DotUpstream> ups;
    for (const auto& s : raw_ups) if (auto u = parse_upstream_spec(s)) ups.push_back(std::move(*u));
    const bool tls = dot_enabled && std::any_of(ups.begin(), ups.end(), [](const auto& u) { return u.is_dot(); });
    out += "forward-zone:\n    name: \"" + std::string(name) + ".\"\n";
    if (fwd_first) out += "    forward-first: no\n";
    if (tls) out += "    forward-tls-upstream: yes\n";
    for (const auto& u : ups)
        if (!tls || u.is_dot()) out += "    forward-addr: " + (tls ? u.to_unbound_addr() : u.to_plain_unbound_addr()) + "\n";
}
}  // namespace

std::string DotUpstream::to_unbound_addr() const { return ip + (port ? "@" + std::to_string(*port) : "") + (tls_sni.empty() ? "" : "#" + tls_sni); }
std::string DotUpstream::to_plain_unbound_addr() const { return (port && *port != 853) ? (ip + "@" + std::to_string(*port)) : ip; }
std::optional<DotUpstream> parse_upstream_spec(std::string_view spec) {
    spec = trim_sv(spec);
    if (spec.empty() || spec.find("://") != std::string_view::npos) return std::nullopt;
    for (char c : spec) if (is_ws(c)) return std::nullopt;
    const auto hash = spec.find('#');
    std::string tls_sni;
    if (hash != std::string_view::npos) { auto sni = normalize_sni(spec.substr(hash + 1)); if (!sni) return std::nullopt; tls_sni = std::move(*sni); }
    const std::string_view addr_port = spec.substr(0, hash);
    const auto at = addr_port.find('@');
    std::optional<std::uint16_t> port;
    if (at != std::string_view::npos) {
        const std::string_view pr = addr_port.substr(at + 1);
        if (pr.empty() || pr.size() > 5) return std::nullopt;
        std::uint32_t v = 0;
        for (char c : pr) { if (c < '0' || c > '9') return std::nullopt; v = v * 10U + std::uint32_t(c - '0'); }
        if (v < 1 || v > 65535) return std::nullopt;
        port = static_cast<std::uint16_t>(v);
    } else if (!tls_sni.empty()) port = 853;
    std::string_view ip_raw = addr_port.substr(0, at);
    bool allow_v4 = true;
    if (ip_raw.size() > 2 && ip_raw.front() == '[' && ip_raw.back() == ']') { ip_raw.remove_prefix(1); ip_raw.remove_suffix(1); allow_v4 = false; }
    auto parsed = parse_ip_raw(ip_raw, allow_v4);
    if (!parsed || !is_routable_upstream(*parsed)) return std::nullopt;
    return DotUpstream{std::move(parsed->canonical), port, std::move(tls_sni)};
}
bool is_internal_tunnel_dns(std::string_view ip) noexcept {
    auto p = parse_ip_raw(strip_addr_meta(ip));
    if (!p) return false;
    if (p->family == AF_INET) {
        const std::uint32_t u = p->v4;
        return (u & 0xFF000000U) == 0x0A000000U || (u & 0xFFF00000U) == 0xAC100000U ||
               (u & 0xFFFF0000U) == 0xC0A80000U || (u & 0xFFC00000U) == 0x64400000U;
    }
    return (p->v6[0] & 0xFEU) == 0xFCU;
}
std::vector<std::string> select_internal_tunnel_dns(
    const std::vector<std::string>& profile_dns_servers,
    const std::vector<std::string>& horizon_local_dns_servers, bool disable_ipv6) {
    std::vector<std::string> lan, out;
    for (const auto& s : horizon_local_dns_servers) if (auto p = parse_ip_raw(strip_addr_meta(s))) lan.push_back(std::move(p->canonical));
    for (const auto& raw : profile_dns_servers) {
        if (!is_internal_tunnel_dns(raw)) continue;
        auto p = parse_ip_raw(strip_addr_meta(raw));
        if (!p || (disable_ipv6 && p->family == AF_INET6)) continue;
        if (std::find(lan.begin(), lan.end(), p->canonical) == lan.end() &&
            std::find(out.begin(), out.end(), p->canonical) == out.end()) out.push_back(std::move(p->canonical));
    }
    return out;
}
std::vector<DotUpstream> select_root_dot_upstreams(
    const std::vector<DotUpstream>& policy_root_dot, bool tunnel_active,
    std::string_view fallback_gateway, bool disable_ipv6, bool dot_reachable) {
    if (!tunnel_active && !dot_reachable && !fallback_gateway.empty())
        if (auto gw = parse_upstream_spec(fallback_gateway)) return {DotUpstream{std::move(gw->ip), std::nullopt, ""}};
    std::vector<DotUpstream> out;
    for (const auto& u : policy_root_dot) if (!u.tls_sni.empty() && (!disable_ipv6 || !u.is_ipv6())) out.push_back(u);
    if (!out.empty()) return out;
    for (const auto spec : kDefaultRootDot)
        if (auto u = parse_upstream_spec(spec); u && (!disable_ipv6 || !u->is_ipv6())) out.push_back(std::move(*u));
    return out;
}
std::string render_forward_config(const ForwardPlan& plan) {
    std::string out = "server:\n";
    if (plan.disable_ipv6) { out += "    do-ip6: no\n"; if (plan.emit_aaaa_block) out += "    local-zone: \".\" block_aaaa\n"; }
    out += "    local-zone: \"use-application-dns.net.\" always_nxdomain\n";
    if (plan.tunnel_loopback_mode) out += "    tcp-upstream: yes\n";
    if (!plan.tls_cert_bundle.empty()) out += "    tls-cert-bundle: \"" + plan.tls_cert_bundle + "\"\n    tls-upstream: yes\n";
    const std::string hz = clean_zone(plan.horizon_local_zone);
    const bool hz_on = plan.horizon_trusted && !hz.empty() && !plan.horizon_local_dns_servers.empty();
    if (hz_on)
        out += "    domain-insecure: \"" + hz + ".\"\n    private-domain: \"" + hz + ".\"\n"
               "    local-zone: \"" + hz + ".\" " + (plan.disable_ipv6 ? "block_aaaa\n" : "transparent\n");
    std::vector<std::string> sealed;
    for (const auto& z : plan.horizon_sealed_zones) if (auto cz = clean_zone(z); !cz.empty()) sealed.push_back(std::move(cz));
    if (!hz_on || hz != "lan") sealed.push_back("lan");
    std::sort(sealed.begin(), sealed.end()); sealed.erase(std::unique(sealed.begin(), sealed.end()), sealed.end());
    for (const auto& z : sealed) out += "    local-zone: \"" + z + ".\" always_nxdomain\n";
    if (hz_on) append_ups_zone(out, hz, true, plan.horizon_local_dns_servers, plan.dot_enabled);
    if (!plan.split_domains.empty() && !plan.split_upstreams.empty())
        for (const auto& d : plan.split_domains)
            if (auto cd = clean_zone(d); !cd.empty()) append_ups_zone(out, cd, false, plan.split_upstreams, plan.dot_enabled);
    out += "forward-zone:\n    name: \".\"\n    forward-first: no\n";
    const auto internal = plan.tunnel_active
        ? select_internal_tunnel_dns(plan.tunnel_dns, hz_on ? plan.horizon_local_dns_servers : std::vector<std::string>{}, plan.disable_ipv6)
        : std::vector<std::string>{};
    if (!internal.empty()) {
        if (plan.tunnel_loopback_mode && plan.tunnel_loopback_port) out += "    forward-addr: 127.0.0.1@" + std::to_string(plan.tunnel_loopback_port) + "\n";
        else for (const auto& ip : internal) out += "    forward-addr: " + ip + "\n";
    } else if (!plan.tunnel_active && plan.horizon_trusted && !plan.horizon_root_fallback_gateway.empty() && !plan.dot_reachable) {
        out += "    forward-addr: " + plan.horizon_root_fallback_gateway + "\n";
    } else {
        std::vector<DotUpstream> parsed_root;
        for (const auto& s : plan.root_dot_upstreams) if (auto u = parse_upstream_spec(s)) parsed_root.push_back(std::move(*u));
        out += "    forward-tls-upstream: yes\n";
        for (const auto& u : select_root_dot_upstreams(parsed_root, plan.tunnel_active, "", plan.disable_ipv6, true))
            out += "    forward-addr: " + ((plan.tunnel_loopback_mode && plan.tunnel_loopback_port)
                ? ("127.0.0.1@" + std::to_string(plan.tunnel_loopback_port) + "#" + u.tls_sni) : u.to_unbound_addr()) + "\n";
    }
    return out;
}
}  // namespace awgcore::resolver
