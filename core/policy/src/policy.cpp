#include "policy/policy.hpp"
#include <algorithm>
#include <utility>

namespace awgcore::policy {
namespace {
using ports::Direction;
bool hit(const std::vector<std::uint32_t>& set, std::uint32_t ip) noexcept {
    return std::find(set.begin(), set.end(), ip) != set.end();
}
bool hit(const std::vector<Network>& set, std::uint32_t ip) noexcept {
    return std::any_of(set.begin(), set.end(), [ip](Network n) { return n.contains(ip); });
}
bool local(std::uint32_t ip) noexcept {
    return (ip >> 24) == 127 || (ip >> 16) == 0xa9fe || (ip >> 28) == 14 || ip == 0xffffffffU;
}
bool suffix(std::string_view name, std::string_view zone) noexcept {
    return !zone.empty() && name.ends_with(zone) &&
           (name.size() == zone.size() || name[name.size() - zone.size() - 1] == '.');
}
bool public_non_cdn(std::uint32_t ip) noexcept {
    // Broad .ru learning must never divert unrelated names on shared CDNs.
    // Cloudflare ranges from awg_dns_nft.py at the sync.lock.json revision.
    static constexpr Network excluded[] = {
        {0xadf53000U, 0xfffff000U},  // 173.245.48.0/20
        {0x6715f400U, 0xfffffc00U},  // 103.21.244.0/22
        {0x6716c800U, 0xfffffc00U},  // 103.22.200.0/22
        {0x671f0400U, 0xfffffc00U},  // 103.31.4.0/22
        {0x8d654000U, 0xffffc000U},  // 141.101.64.0/18
        {0x6ca2c000U, 0xffffc000U},  // 108.162.192.0/18
        {0xbe5df000U, 0xfffff000U},  // 190.93.240.0/20
        {0xbc726000U, 0xfffff000U},  // 188.114.96.0/20
        {0xc5eaf000U, 0xfffffc00U},  // 197.234.240.0/22
        {0xc6298000U, 0xffff8000U},  // 198.41.128.0/17
        {0xa29e0000U, 0xfffe0000U},  // 162.158.0.0/15
        {0x68100000U, 0xfff80000U},  // 104.16.0.0/13
        {0x68180000U, 0xfffc0000U},  // 104.24.0.0/14
        {0xac400000U, 0xfff80000U},  // 172.64.0.0/13
        {0x83004800U, 0xfffffc00U},  // 131.0.72.0/22
        {0x00000000U, 0xff000000U},  // 0.0.0.0/8
        {0x0a000000U, 0xff000000U},  // 10.0.0.0/8
        {0x64400000U, 0xffc00000U},  // 100.64.0.0/10
        {0x7f000000U, 0xff000000U},  // 127.0.0.0/8
        {0xa9fe0000U, 0xffff0000U},  // 169.254.0.0/16
        {0xac100000U, 0xfff00000U},  // 172.16.0.0/12
        {0xc0000000U, 0xffffff00U},  // 192.0.0.0/24
        {0xc0000200U, 0xffffff00U},  // 192.0.2.0/24
        {0xc0586300U, 0xffffff00U},  // 192.88.99.0/24
        {0xc0a80000U, 0xffff0000U},  // 192.168.0.0/16
        {0xc6120000U, 0xfffe0000U},  // RFC 2544 benchmarking range, /15
        {0xc6336400U, 0xffffff00U},  // 198.51.100.0/24
        {0xcb007100U, 0xffffff00U},  // 203.0.113.0/24
        {0xe0000000U, 0xe0000000U},  // 224.0.0.0/3
    };
    for (auto net : excluded) if (net.contains(ip)) return false;
    return true;
}
std::uint32_t rd_be32(const std::uint8_t* p) noexcept {
    return (std::uint32_t{p[0]} << 24U) | (std::uint32_t{p[1]} << 16U) |
           (std::uint32_t{p[2]} << 8U) | std::uint32_t{p[3]};
}
bool is_public_unicast_v4(std::uint32_t ip) noexcept {
    const std::uint32_t a = ip >> 24U;
    if (a == 0U || a == 10U || a == 127U || a >= 224U) return false;
    if ((ip & 0xFFC00000U) == 0x64400000U) return false;  // 100.64.0.0/10
    if ((ip & 0xFFFF0000U) == 0xA9FE0000U) return false;  // 169.254.0.0/16
    if ((ip & 0xFFF00000U) == 0xAC100000U) return false;  // 172.16.0.0/12
    if ((ip & 0xFFFF0000U) == 0xC0A80000U) return false;  // 192.168.0.0/16
    return true;
}
bool overlaps_reserved_v4(std::uint32_t first, std::uint32_t last) noexcept {
    static constexpr IpInterval kRes[] = {
        {0x00000000U, 0x00FFFFFFU}, {0x0A000000U, 0x0AFFFFFFU}, {0x64400000U, 0x647FFFFFU},
        {0x7F000000U, 0x7FFFFFFFU}, {0xA9FE0000U, 0xA9FEFFFFU}, {0xAC100000U, 0xAC1FFFFFU},
        {0xC0000000U, 0xC00000FFU}, {0xC0000200U, 0xC00002FFU}, {0xC0A80000U, 0xC0A8FFFFU},
        {0xC6120000U, 0xC613FFFFU}, {0xC6336400U, 0xC63364FFU}, {0xCB007100U, 0xCB0071FFU},
        {0xE0000000U, 0xFFFFFFFFU},
    };
    return std::any_of(std::begin(kRes), std::end(kRes), [&](IpInterval r) { return first <= r.last && last >= r.first; });
}
bool is_ru_tld(std::string_view lower) noexcept {
    return suffix(lower, "ru") || suffix(lower, "su") || suffix(lower, "xn--p1ai");
}
constexpr std::size_t kMinPackedRuIntervals = 1000U;
constexpr std::size_t kMaxAutoRuDomains = 4096U;
}  // namespace

std::vector<IpInterval> coalesce_intervals(std::vector<IpInterval> raw) {
    std::erase_if(raw, [](const IpInterval& iv) { return iv.first > iv.last; });
    if (raw.empty()) return raw;
    std::sort(raw.begin(), raw.end(), [](const IpInterval& a, const IpInterval& b) {
        return (a.first != b.first) ? (a.first < b.first) : (a.last < b.last);
    });
    std::vector<IpInterval> out;
    out.reserve(raw.size());
    out.push_back(raw.front());
    for (std::size_t i = 1; i < raw.size(); ++i) {
        auto& cur = out.back();
        if (cur.last == 0xFFFFFFFFU || raw[i].first <= cur.last + 1U) {
            if (raw[i].last > cur.last) cur.last = raw[i].last;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

std::vector<IpInterval> coalesce_networks(const std::vector<Network>& nets) {
    std::vector<IpInterval> raw;
    raw.reserve(nets.size());
    for (const auto& n : nets) {
        const std::uint32_t first = n.base & n.mask;
        const std::uint32_t last = first | (~n.mask);
        raw.push_back({first, last});
    }
    return coalesce_intervals(std::move(raw));
}

bool contains_interval(const std::vector<IpInterval>& sorted, std::uint32_t ip) noexcept {
    if (sorted.empty()) return false;
    auto it = std::upper_bound(sorted.begin(), sorted.end(), ip,
                               [](std::uint32_t val, const IpInterval& iv) { return val < iv.first; });
    if (it == sorted.begin()) return false;
    --it;
    return ip <= it->last;
}

std::vector<IpInterval> parse_packed_ru_intervals(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kMinPackedRuIntervals * 8U || (bytes.size() % 8U) != 0U) return {};
    std::vector<IpInterval> raw;
    raw.reserve(bytes.size() / 8U);
    for (std::size_t off = 0; off < bytes.size(); off += 8U) {
        const std::uint32_t first = rd_be32(bytes.data() + off);
        const std::uint32_t last = rd_be32(bytes.data() + off + 4U);
        if (first > last || !is_public_unicast_v4(first) || !is_public_unicast_v4(last)) continue;
        if ((last - first) > 0x00FFFFFFU || overlaps_reserved_v4(first, last)) continue;
        raw.push_back({first, last});
    }
    auto merged = coalesce_intervals(std::move(raw));
    if (merged.size() < kMinPackedRuIntervals) return {};
    return merged;
}

void Rules::learn(std::string_view qname, std::uint32_t ip) {
    while (qname.ends_with('.')) qname.remove_suffix(1);
    std::string lower(qname);
    for (char& ch : lower) if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
    const DomainRule* match = nullptr;
    for (const auto& entry : domains) {
        if ((!match || entry.suffix.size() > match->suffix.size()) && suffix(lower, entry.suffix)) {
            match = &entry;
        }
    }
    if (match) {
        if (match->direction == Direction::Vpn || match->direction == Direction::Direct) {
            auto& ips = match->direction == Direction::Vpn ? vpn_ips : direct_ips;
            std::erase(match->direction == Direction::Vpn ? direct_ips : vpn_ips, ip);
            if (!hit(ips, ip)) ips.push_back(ip);
        }
    } else if (ru_tld_bypass && is_ru_tld(lower) && public_non_cdn(ip) && !hit(ru_ips, ip)) {
        ru_ips.push_back(ip);
    } else if (ru_tld_bypass && public_non_cdn(ip) &&
               (contains_interval(direct_intervals, ip) || hit(direct, ip))) {
        if (!hit(ru_ips, ip)) ru_ips.push_back(ip);
        if (!lower.empty() && auto_ru_domains.size() < kMaxAutoRuDomains &&
            std::find(auto_ru_domains.begin(), auto_ru_domains.end(), lower) == auto_ru_domains.end()) {
            auto_ru_domains.emplace_back(lower);
        }
    }
}

PolicyEngine::PolicyEngine(bool tunnel_active, bool kill_switch) noexcept {
    rules_.tunnel_active = tunnel_active;
    rules_.kill_switch = kill_switch;
}
PolicyEngine::PolicyEngine(Rules rules) noexcept : rules_(std::move(rules)) {
    std::vector<IpInterval> combined = rules_.direct_intervals;
    combined.reserve(combined.size() + rules_.direct.size());
    for (const auto& n : rules_.direct) {
        const std::uint32_t first = n.base & n.mask;
        combined.push_back({first, first | (~n.mask)});
    }
    direct_iv_ = coalesce_intervals(std::move(combined));
}

ports::Decision PolicyEngine::decide(const ports::FlowKey& flow) const noexcept {
    const auto& r = rules_;
    const auto ip = flow.dst_ipv4;
    if (local(ip)) return {Direction::Local, "loopback_or_link_local"};
    const bool dns = (flow.proto == ports::Proto::Tcp || flow.proto == ports::Proto::Udp) &&
                     (flow.dst_port == 53 || flow.dst_port == 853);
    if (dns && r.trusted_horizon && hit(r.horizon_dns, ip)) return {Direction::Direct, "horizon_lan_dns"};
    if (flow.proto == ports::Proto::Tcp && flow.dst_port == 853 && hit(r.wan_dot, ip))
        return {Direction::Direct, "own_upstream_dot"};
    if (dns && r.tunnel_active && hit(r.tunnel_dns, ip)) return {Direction::Vpn, "tunnel_internal_dns"};
    if ((r.bypass_lan || !r.tunnel_active) && hit(r.local, ip)) return {Direction::Direct, "local_subnets_v4"};
    if (flow.uid >= 0) {
        for (auto app : r.apps) if (app.uid == flow.uid) return {app.direction, "app_split"};
    }
    if (hit(r.vpn_ips, ip)) return {Direction::Vpn, "vpn_domains_v4"};
    if (hit(r.direct_ips, ip)) return {Direction::Direct, "direct_domains_v4"};
    if (hit(r.vpn_override, ip)) return {Direction::Vpn, "vpn_override_v4"};
    if (hit(r.profile_split, ip)) return {r.default_vpn ? Direction::Direct : Direction::Vpn, "profile_split_v4"};
    if (contains_interval(direct_iv_, ip)) return {Direction::Direct, "ru_bypass_v4"};
    if (r.ru_tld_bypass && hit(r.ru_ips, ip)) return {Direction::Direct, "ru_tld_domains_v4"};
    if (r.default_vpn && (r.tunnel_active || r.kill_switch)) return {Direction::Vpn, "default_mode_vpn"};
    return {Direction::Direct, "default_mode_direct"};
}
}  // namespace awgcore::policy
