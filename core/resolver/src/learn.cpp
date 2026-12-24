#include "resolver/learn.hpp"
#include <algorithm>

namespace awgcore::resolver {
namespace {
constexpr std::uint16_t u16_be(std::span<const std::uint8_t> b, std::size_t o) noexcept { return std::uint16_t((std::uint16_t{b[o]} << 8) | b[o + 1]); }
constexpr std::uint32_t u32_be(std::span<const std::uint8_t> b, std::size_t o) noexcept {
    return (std::uint32_t{b[o]} << 24) | (std::uint32_t{b[o + 1]} << 16) | (std::uint32_t{b[o + 2]} << 8) | b[o + 3];
}
constexpr std::uint32_t ip4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) noexcept {
    return (std::uint32_t{a} << 24) | (std::uint32_t{b} << 16) | (std::uint32_t{c} << 8) | d;
}
constexpr std::uint32_t m4(unsigned p) noexcept { return p ? (0xFFFFFFFFU << (32U - p)) : 0U; }
struct CidrV4 { std::uint32_t net, mask; };
constexpr std::array<CidrV4, 29> kExcludedRuV4{{
    {ip4(0,0,0,0),m4(8)},    {ip4(10,0,0,0),m4(8)},    {ip4(100,64,0,0),m4(10)},{ip4(127,0,0,0),m4(8)},   {ip4(169,254,0,0),m4(16)},
    {ip4(172,16,0,0),m4(12)},{ip4(192,0,0,0),m4(24)},  {ip4(192,0,2,0),m4(24)},  {ip4(192,168,0,0),m4(16)},{ip4(198,18,0,0),m4(15)},
    {ip4(198,51,100,0),m4(24)},{ip4(203,0,113,0),m4(24)},{ip4(224,0,0,0),m4(4)},{ip4(240,0,0,0),m4(4)},
    {ip4(173,245,48,0),m4(20)},{ip4(103,21,244,0),m4(22)},{ip4(103,22,200,0),m4(22)},{ip4(103,31,4,0),m4(22)},{ip4(141,101,64,0),m4(18)},
    {ip4(108,162,192,0),m4(18)},{ip4(190,93,240,0),m4(20)},{ip4(188,114,96,0),m4(20)},{ip4(197,234,240,0),m4(22)},{ip4(198,41,128,0),m4(17)},
    {ip4(162,158,0,0),m4(15)},{ip4(104,16,0,0),m4(13)},{ip4(104,24,0,0),m4(14)}, {ip4(172,64,0,0),m4(13)}, {ip4(131,0,72,0),m4(22)},
}};
bool skip_dns_name(std::span<const std::uint8_t> w, std::size_t off, std::size_t& next) noexcept {
    std::size_t cur = off, end = 0, jumps = 0, octets = 0; bool jumped = false;
    while (cur < w.size()) {
        const std::uint8_t len = w[cur];
        if (len == 0) { next = jumped ? end : (cur + 1); return true; }
        if ((len & 0xC0U) == 0xC0U) {
            if (cur + 1 >= w.size() || ++jumps > 16U) return false;
            const std::size_t ptr = (std::size_t{len & 0x3FU} << 8) | w[cur + 1];
            if (ptr >= w.size()) return false;
            if (!jumped) { end = cur + 2; jumped = true; }
            cur = ptr; continue;
        }
        if ((len & 0xC0U) != 0 || cur + 1 + len > w.size() || (octets += 1U + len) > 255U) return false;
        cur += 1U + len;
    }
    return false;
}
bool skip_questions(std::span<const std::uint8_t> w, std::size_t& off) noexcept {
    const std::uint16_t qd = u16_be(w, 4); off = 12;
    for (std::uint16_t i = 0; i < qd; ++i) { if (!skip_dns_name(w, off, off) || off + 4 > w.size()) return false; off += 4; }
    return true;
}
bool trim_domain(std::string_view& raw) noexcept {
    auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!raw.empty() && ws(raw.front())) raw.remove_prefix(1);
    while (!raw.empty() && ws(raw.back())) raw.remove_suffix(1);
    while (!raw.empty() && raw.back() == '.') raw.remove_suffix(1);
    return !raw.empty();
}
bool next_rev_label(std::string_view& rem, std::string& lbl) noexcept {
    const std::size_t dot = rem.rfind('.'), start = (dot == std::string_view::npos) ? 0 : dot + 1;
    if (start >= rem.size() || dot == 0) return false;
    lbl.clear();
    for (std::size_t i = start; i < rem.size(); ++i)
        lbl.push_back((rem[i] >= 'A' && rem[i] <= 'Z') ? char(rem[i] + ('a' - 'A')) : rem[i]);
    rem = (dot == std::string_view::npos) ? std::string_view{} : rem.substr(0, dot);
    return true;
}
}  // namespace

std::uint32_t clamp_relative_ttl(std::uint32_t ttl) noexcept { return std::clamp(ttl, MIN_RELATIVE_TTL, MAX_RELATIVE_TTL); }
ExtractedIps extract_ips_from_wire(std::span<const std::uint8_t> wire, std::uint32_t default_ttl) noexcept {
    ExtractedIps out{{}, clamp_relative_ttl(default_ttl)}; std::size_t off = 12;
    if (wire.size() < 12 || !skip_questions(wire, off)) return out;
    const std::uint16_t an = u16_be(wire, 6); bool have_ttl = false; std::uint32_t min_ttl = out.ttl;
    for (std::uint16_t i = 0; i < an; ++i) {
        if (!skip_dns_name(wire, off, off)) return {{}, clamp_relative_ttl(default_ttl)};
        if (off + 10 > wire.size()) break;
        const std::uint16_t rtype = u16_be(wire, off), rclass = u16_be(wire, off + 2), rdlen = u16_be(wire, off + 8);
        const std::uint32_t ttl = u32_be(wire, off + 4); off += 10;
        if (off + rdlen > wire.size()) break;
        if (rclass == 1 && ((rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16))) {
            if (rtype == 1) out.ips.push_back(IpAddr::from_v4(u32_be(wire, off)));
            else { std::array<std::uint8_t, 16> v6{}; std::copy_n(wire.data() + off, 16, v6.begin()); out.ips.push_back(IpAddr::from_v6(v6)); }
            const std::uint32_t rel = clamp_relative_ttl(ttl);
            min_ttl = have_ttl ? std::min(min_ttl, rel) : rel; have_ttl = true;
        }
        off += rdlen;
    }
    if (have_ttl) out.ttl = min_ttl;
    return out;
}
bool is_routable_domain_ip(const IpAddr& ip) noexcept {
    if (ip.family == 4) {
        const std::uint32_t u = ip.v4_host();
        return u != 0U && u != 0xFFFFFFFFU && (u & 0xFF000000U) != 0x7F000000U && (u & 0xFFFF0000U) != 0xA9FE0000U && (u & 0xF0000000U) != 0xE0000000U;
    }
    if (ip.family == 6) {
        bool z15 = true; for (std::size_t i = 0; i < 15; ++i) z15 &= (ip.bytes[i] == 0);
        return !(z15 && (ip.bytes[15] == 0 || ip.bytes[15] == 1)) && !(ip.bytes[0] == 0xFE && (ip.bytes[1] & 0xC0U) == 0x80U) && ip.bytes[0] != 0xFF;
    }
    return false;
}
bool is_public_ru_tld_ipv4(std::uint32_t ipv4, std::span<const Ipv4Interval> covered) noexcept {
    for (const auto& c : kExcludedRuV4) if ((ipv4 & c.mask) == c.net) return false;
    for (const auto& iv : covered) if (ipv4 >= iv.first && ipv4 <= iv.last) return false;
    return true;
}
SuffixTrie::SuffixTrie(bool with_static_ru_tlds) {
    nodes_.push_back(Node{});
    if (with_static_ru_tlds) { insert("ru", LearnDirection::RuTld); insert("su", LearnDirection::RuTld); insert("xn--p1ai", LearnDirection::RuTld); }
}
bool SuffixTrie::insert(std::string_view domain, LearnDirection dir) {
    if (dir == LearnDirection::None || !trim_domain(domain)) return false;
    std::vector<std::string> labels; std::string lbl;
    while (!domain.empty()) { if (!next_rev_label(domain, lbl)) return false; labels.push_back(lbl); }
    std::uint32_t cur = 0; std::size_t idx = 0;
    for (; idx < labels.size(); ++idx) {
        auto it = std::find_if(nodes_[cur].children.begin(), nodes_[cur].children.end(), [&](const Child& c) { return c.label == labels[idx]; });
        if (it == nodes_[cur].children.end()) break; else cur = it->node;
    }
    if (nodes_.size() + (labels.size() - idx) > kMaxNodes) return false;
    for (; idx < labels.size(); ++idx) {
        const auto nid = static_cast<std::uint32_t>(nodes_.size());
        nodes_.push_back(Node{}); nodes_[cur].children.push_back(Child{std::move(labels[idx]), nid}); cur = nid;
    }
    if (std::uint8_t(dir) >= std::uint8_t(nodes_[cur].dir)) nodes_[cur].dir = dir;
    return true;
}
LearnDirection SuffixTrie::match(std::string_view qname) const noexcept {
    if (!trim_domain(qname)) return LearnDirection::None;
    std::uint32_t cur = 0; LearnDirection matched = LearnDirection::None; std::string lbl;
    while (!qname.empty()) {
        if (!next_rev_label(qname, lbl)) return LearnDirection::None;
        auto it = std::find_if(nodes_[cur].children.begin(), nodes_[cur].children.end(), [&](const Child& c) { return c.label == lbl; });
        if (it == nodes_[cur].children.end()) break;
        cur = it->node; if (nodes_[cur].dir != LearnDirection::None) matched = nodes_[cur].dir;
    }
    return matched;
}
LearnEngine::LearnEngine(SuffixTrie trie, std::uint32_t default_ttl, std::vector<Ipv4Interval> covered) noexcept
    : trie_(std::move(trie)), default_ttl_(clamp_relative_ttl(default_ttl)), covered_(std::move(covered)) {}
std::size_t LearnEngine::on_wire_reply(std::string_view qname, std::span<std::uint8_t> wire_mutable, bool kill_switch, ILearnSink& sink) const noexcept {
    if (wire_mutable.size() < 12 || qname.empty()) return wire_mutable.size();
    const LearnDirection dir = trie_.match(qname);
    if (dir == LearnDirection::None) return wire_mutable.size();
    auto parsed = extract_ips_from_wire(wire_mutable, default_ttl_); std::vector<IpAddr> filtered;
    for (const auto& ip : parsed.ips) {
        const bool keep = (dir == LearnDirection::RuTld) ? (ip.family == 4 && is_public_ru_tld_ipv4(ip.v4_host(), covered_)) : is_routable_domain_ip(ip);
        if (keep && std::find(filtered.begin(), filtered.end(), ip) == filtered.end() && filtered.size() < 256U) filtered.push_back(ip);
    }
    if (filtered.empty()) return wire_mutable.size();
    const std::uint32_t ttl = (dir == LearnDirection::RuTld) ? std::min(parsed.ttl, MAX_RU_TLD_TTL) : parsed.ttl;
    if (sink.on_learned(dir, ttl, filtered) || !kill_switch) return wire_mutable.size();
    std::size_t out_len = 12;
    if (!skip_questions(wire_mutable, out_len)) { wire_mutable[4] = 0; wire_mutable[5] = 0; out_len = 12; }
    wire_mutable[2] = std::uint8_t((wire_mutable[2] & 0x79U) | 0x80U); wire_mutable[3] = std::uint8_t((wire_mutable[3] & 0x80U) | 0x02U);
    for (std::size_t i = 6; i < 12; ++i) wire_mutable[i] = 0;
    return out_len;
}
}  // namespace awgcore::resolver
