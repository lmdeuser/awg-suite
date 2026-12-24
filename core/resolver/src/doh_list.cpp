#include "resolver/doh_list.hpp"
#include <utility>

namespace awgcore::resolver {
namespace {
constexpr std::uint32_t ip4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) noexcept {
    return (std::uint32_t{a} << 24) | (std::uint32_t{b} << 16) | (std::uint32_t{c} << 8) | d;
}
constexpr std::uint32_t m4(unsigned p) noexcept { return 0xFFFFFFFFU << (32U - p); }
struct CfCidr { std::uint32_t net, mask; };
constexpr std::array<CfCidr, 15> kCloudflareV4{{
    {ip4(173,245,48,0), m4(20)}, {ip4(103,21,244,0), m4(22)}, {ip4(103,22,200,0), m4(22)},
    {ip4(103,31,4,0),   m4(22)}, {ip4(141,101,64,0), m4(18)}, {ip4(108,162,192,0), m4(18)},
    {ip4(190,93,240,0), m4(20)}, {ip4(188,114,96,0), m4(20)}, {ip4(197,234,240,0), m4(22)},
    {ip4(198,41,128,0), m4(17)}, {ip4(162,158,0,0),  m4(15)}, {ip4(104,16,0,0),   m4(13)},
    {ip4(104,24,0,0),   m4(14)}, {ip4(172,64,0,0),   m4(13)}, {ip4(131,0,72,0),   m4(22)}}};
constexpr bool is_ws(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}
std::string_view trim_ws(std::string_view s) noexcept {
    while (!s.empty() && is_ws(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_ws(s.back())) s.remove_suffix(1);
    return s;
}
bool parse_octet(std::string_view tok, std::uint8_t& out) noexcept {
    if (tok.empty() || tok.size() > 3 || (tok.size() > 1 && tok[0] == '0')) return false;
    std::uint32_t v = 0;
    for (char c : tok) {
        if (c < '0' || c > '9') return false;
        v = v * 10U + static_cast<std::uint32_t>(c - '0');
    }
    if (v > 255U) return false;
    out = static_cast<std::uint8_t>(v);
    return true;
}
bool parse_ipv4_strict(std::string_view s, std::uint32_t& out) noexcept {
    std::size_t pos = 0; std::uint32_t acc = 0;
    for (int i = 0; i < 4; ++i) {
        const std::size_t dot = s.find('.', pos);
        if ((i < 3 && dot == std::string_view::npos) || (i == 3 && dot != std::string_view::npos)) return false;
        const std::size_t end = (i < 3) ? dot : s.size();
        std::uint8_t oct = 0;
        if (!parse_octet(s.substr(pos, end - pos), oct)) return false;
        acc = (acc << 8) | oct;
        pos = end + 1;
    }
    out = acc;
    return true;
}
bool parse_prefix_len(std::string_view s, std::uint8_t& out) noexcept {
    if (s.empty()) return false;
    std::uint32_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10U + static_cast<std::uint32_t>(c - '0');
        if (v > 32U) return false;
    }
    out = static_cast<std::uint8_t>(v);
    return true;
}
std::string format_cidr(std::uint32_t net, std::uint8_t prefix) {
    return std::to_string((net >> 24) & 0xFFU) + "." + std::to_string((net >> 16) & 0xFFU) + "." +
           std::to_string((net >> 8) & 0xFFU) + "." + std::to_string(net & 0xFFU) + "/" +
           std::to_string(static_cast<unsigned>(prefix));
}
DohParseResult fail(std::size_t ln, std::string_view msg) {
    return {false, {}, "doh-endpoints line " + std::to_string(ln) + ": " + std::string(msg)};
}
}  // namespace

void DohEndpointSet::add(DohCidr c) {
    for (const auto& e : entries_) {
        if (e.network_host == c.network_host && e.prefix == c.prefix) return;
    }
    entries_.push_back(std::move(c));
}
bool DohEndpointSet::contains(std::uint32_t ipv4_host_order) const noexcept {
    for (const auto& e : entries_) {
        if ((ipv4_host_order & e.mask_host) == e.network_host) return true;
    }
    return false;
}
std::string_view default_doh_endpoints_text() noexcept {
    return "# Public DNS-over-HTTPS resolvers (synced with homegw/etc/homegw/doh-endpoints)\n"
           "# Cloudflare\n1.1.1.1\n1.0.0.1\n1.1.1.2\n1.0.0.2\n1.1.1.3\n1.0.0.3\n"
           "# Google\n8.8.8.8\n8.8.4.4\n"
           "# Quad9\n9.9.9.9\n9.9.9.10\n9.9.9.11\n149.112.112.112\n149.112.112.9\n149.112.112.10\n"
           "# AdGuard DNS\n94.140.14.14\n94.140.15.15\n94.140.14.15\n94.140.15.16\n"
           "# OpenDNS\n208.67.222.222\n208.67.220.220\n"
           "# NextDNS\n45.90.28.0/24\n45.90.30.0/24\n"
           "# Yandex DNS\n77.88.8.8\n77.88.8.1\n77.88.8.88\n77.88.8.2\n"
           "# Mullvad\n194.242.2.2\n194.242.2.4\n"
           "# ControlD\n76.76.2.0/24\n76.76.10.0/24\n"
           "# DNS.SB\n185.222.222.222\n45.11.45.11\n"
           "# CleanBrowsing\n185.228.168.9\n185.228.169.9\n";
}
DohParseResult parse_doh_endpoints(std::string_view text) noexcept {
    DohEndpointSet set; std::size_t pos = 0, line_no = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos), end = (nl == std::string_view::npos) ? text.size() : nl;
        std::string_view entry = text.substr(pos, end - pos);
        ++line_no; pos = (nl == std::string_view::npos) ? text.size() + 1 : nl + 1;
        if (const std::size_t hash = entry.find('#'); hash != std::string_view::npos) entry = entry.substr(0, hash);
        entry = trim_ws(entry);
        if (entry.empty()) continue;
        for (char c : entry) if (is_ws(c)) return fail(line_no, "unexpected whitespace");
        const std::size_t slash = entry.find('/');
        std::uint8_t prefix = 32;
        if (slash != std::string_view::npos && !parse_prefix_len(entry.substr(slash + 1), prefix)) {
            return fail(line_no, "invalid IPv4/CIDR");
        }
        std::uint32_t addr = 0;
        if (!parse_ipv4_strict(entry.substr(0, slash), addr)) return fail(line_no, "invalid IPv4/CIDR");
        if (prefix < 8U || prefix > 32U) return fail(line_no, "prefix length must be /8../32");
        const std::uint32_t mask = m4(prefix);
        if ((addr & ~mask) != 0U) return fail(line_no, "non-strict host bits in CIDR");
        if ((addr & 0xFF000000U) == 0U || (addr & 0xFF000000U) == 0x7F000000U ||
            (prefix >= 16U && (addr & 0xFFFF0000U) == 0xA9FE0000U) ||
            (addr & 0xF0000000U) == 0xE0000000U || (addr & 0xF0000000U) == 0xF0000000U) {
            return fail(line_no, "non-routable DoH endpoint");
        }
        for (const auto& cf : kCloudflareV4) {
            const std::uint32_t cm = mask & cf.mask;
            if ((addr & cm) == (cf.net & cm)) return fail(line_no, "overlaps shared Cloudflare CDN space");
        }
        set.add({addr, mask, prefix, format_cidr(addr, prefix)});
    }
    return {true, std::move(set), {}};
}
}  // namespace awgcore::resolver
