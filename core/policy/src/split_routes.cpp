#include "policy/split_routes.hpp"
#include <arpa/inet.h>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>

namespace awgcore::policy {
namespace {
std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return sv;
}

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

bool parse_pfx(std::string_view sv, int max_bits, int& out) noexcept {
    if (sv.empty() || sv.size() > 3) return false;
    int v = 0;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), v, 10);
    if (ec != std::errc{} || ptr != sv.data() + sv.size() || v < 0 || v > max_bits) return false;
    out = v;
    return true;
}

bool parse_cidr(std::string_view token, int& family, std::string& canonical, Network& net_v4) {
    const std::size_t sl = token.find('/');
    const std::string_view addr_sv = (sl == std::string_view::npos) ? token : token.substr(0, sl);
    if (addr_sv.empty() || addr_sv.size() >= INET6_ADDRSTRLEN) return false;
    std::string addr(addr_sv);
    in_addr a4{};
    if (::inet_pton(AF_INET, addr.c_str(), &a4) == 1) {
        int pfx = 32;
        if (sl != std::string_view::npos && !parse_pfx(token.substr(sl + 1), 32, pfx)) return false;
        if (pfx == 0) return false;
        const std::uint32_t mask = 0xFFFFFFFFU << (32 - pfx);
        const std::uint32_t base = ntohl(a4.s_addr) & mask;
        a4.s_addr = htonl(base);
        char buf[INET_ADDRSTRLEN]{};
        if (!::inet_ntop(AF_INET, &a4, buf, sizeof(buf))) return false;
        family = 4;
        canonical = std::string(buf) + "/" + std::to_string(pfx);
        net_v4 = {base, mask};
        return true;
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, addr.c_str(), &a6) == 1) {
        int pfx = 128;
        if (sl != std::string_view::npos && !parse_pfx(token.substr(sl + 1), 128, pfx)) return false;
        if (pfx == 0) return false;
        for (int i = 0; i < 16; ++i) {
            const int rem = pfx - i * 8;
            if (rem <= 0) a6.s6_addr[i] = 0;
            else if (rem < 8) a6.s6_addr[i] &= static_cast<std::uint8_t>(0xFFU << (8 - rem));
        }
        char buf[INET6_ADDRSTRLEN]{};
        if (!::inet_ntop(AF_INET6, &a6, buf, sizeof(buf))) return false;
        family = 6;
        canonical = std::string(buf) + "/" + std::to_string(pfx);
        return true;
    }
    return false;
}
}  // namespace

ParsedSplitRoutes parse_profile_split_routes(
    std::span<const std::string_view> raw_routes,
    std::string_view default_mode_raw) {
    ParsedSplitRoutes out;
    const std::string dm = (lower_ascii(trim_ws(default_mode_raw)) == "direct") ? "direct" : "vpn";
    for (std::string_view raw : raw_routes) {
        std::string_view s = trim_ws(raw);
        if (s.empty() || s.front() == '#') continue;
        std::vector<std::string_view> parts;
        for (std::size_t i = 0; i < s.size();) {
            while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
            const std::size_t st = i;
            while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) ++i;
            if (i > st) parts.push_back(s.substr(st, i - st));
        }
        std::string explicit_dir;
        std::string_view target;
        if (parts.size() == 2) {
            const std::string d = lower_ascii(parts[0]);
            if (d != "direct" && d != "vpn") continue;
            explicit_dir = d;
            target = parts[1];
        } else if (parts.size() == 1) {
            target = parts[0];
        } else {
            continue;
        }
        int fam = 0;
        std::string canonical;
        Network net_v4{};
        if (!parse_cidr(target, fam, canonical, net_v4)) continue;
        const std::string eff = !explicit_dir.empty() ? explicit_dir : (dm == "direct" ? "vpn" : "direct");
        if (fam == 4) {
            if (dm == "vpn" && eff == "vpn") {
                out.extra_vpn_override_v4.push_back(std::move(canonical));
                out.extra_vpn_nets_v4.push_back(net_v4);
            } else if (dm == "direct" && eff == "direct") {
                continue;
            } else {
                out.profile_split_v4.push_back(std::move(canonical));
                out.profile_split_nets_v4.push_back(net_v4);
            }
        } else {
            if ((dm == "direct" && eff == "vpn") || (dm == "vpn" && eff == "direct")) {
                out.profile_split_v6.push_back(std::move(canonical));
            }
        }
    }
    return out;
}

ParsedSplitRoutes parse_profile_split_routes_text(std::string_view text, std::string_view default_mode) {
    std::vector<std::string_view> entries;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t sep = text.find_first_of(",\n\r", pos);
        const std::string_view item = (sep == std::string_view::npos) ? text.substr(pos) : text.substr(pos, sep - pos);
        if (!trim_ws(item).empty()) entries.push_back(item);
        pos = (sep == std::string_view::npos) ? text.size() : sep + 1;
    }
    return parse_profile_split_routes(entries, default_mode);
}

}  // namespace awgcore::policy
