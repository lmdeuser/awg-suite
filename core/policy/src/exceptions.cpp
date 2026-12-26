#include "policy/exceptions.hpp"
#include "idna.hpp"
#include "parse_util.hpp"
#include <arpa/inet.h>
#include <bit>

namespace awgcore::policy {
namespace {
bool parse_strict_v4_cidr(std::string_view token, int min_pfx, IpInterval& iv, std::string& canonical) {
    const std::size_t sl = token.find('/');
    const std::string_view addr_sv = (sl == std::string_view::npos) ? token : token.substr(0, sl);
    if (addr_sv.empty() || addr_sv.size() >= INET_ADDRSTRLEN) return false;
    std::string addr(addr_sv);
    in_addr a4{};
    if (::inet_pton(AF_INET, addr.c_str(), &a4) != 1) return false;
    int pfx = 32;
    if (sl != std::string_view::npos) {
        const std::string_view ps = token.substr(sl + 1);
        const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
        if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size()) return false;
    }
    if (pfx < min_pfx || pfx > 32) return false;
    const std::uint32_t ip = ntohl(a4.s_addr);
    const std::uint32_t mask = (pfx == 0) ? 0U : (0xFFFFFFFFU << (32 - pfx));
    if ((ip & mask) != ip) return false;
    iv = {ip, ip | (~mask)};
    char buf[INET_ADDRSTRLEN]{};
    if (!::inet_ntop(AF_INET, &a4, buf, sizeof(buf))) return false;
    canonical = std::string(buf) + "/" + std::to_string(pfx);
    return true;
}
std::vector<IpInterval> subtract_interval(const std::vector<IpInterval>& cur, IpInterval cut) {
    std::vector<IpInterval> out;
    for (const auto& iv : cur) {
        if (iv.last < cut.first || iv.first > cut.last) { out.push_back(iv); continue; }
        if (iv.first < cut.first) out.push_back({iv.first, cut.first - 1U});
        if (iv.last > cut.last) out.push_back({cut.last + 1U, iv.last});
    }
    return out;
}
std::vector<std::string> intervals_to_cidrs(const std::vector<IpInterval>& ivs) {
    std::vector<std::string> out;
    for (const auto& iv : coalesce_intervals(ivs)) {
        std::uint64_t lo = iv.first;
        const std::uint64_t hi = iv.last;
        while (lo <= hi) {
            std::uint64_t max_size = (lo == 0ULL) ? (1ULL << 32) : (lo & (~lo + 1ULL));
            const std::uint64_t rem = hi - lo + 1ULL;
            while (max_size > rem) max_size >>= 1U;
            const int pfx = 32 - std::countr_zero(max_size);
            in_addr a4{}; a4.s_addr = htonl(static_cast<std::uint32_t>(lo));
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf))) out.push_back(std::string(buf) + "/" + std::to_string(pfx));
            lo += max_size;
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}
}  // namespace

std::optional<std::string> normalize_domain(std::string_view raw, bool require_multi_label) {
    raw = detail::trim_ws(raw);
    if (raw.empty() || raw.ends_with("..")) {
        return std::nullopt;
    }
    while (!raw.empty() && raw.back() == '.') {
        raw.remove_suffix(1);
    }
    if (raw.empty() || raw.front() == '-') {
        return std::nullopt;
    }
    in_addr a4{};
    in6_addr a6{};
    const std::string buf(raw);
    if (::inet_pton(AF_INET, buf.c_str(), &a4) == 1 ||
        ::inet_pton(AF_INET6, buf.c_str(), &a6) == 1) {
        return std::nullopt;
    }

    std::string out;
    out.reserve(raw.size());
    std::size_t labels = 0;
    std::size_t pos = 0;
    std::size_t last_start = 0;
    while (pos <= raw.size()) {
        const std::size_t dot = raw.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? raw.size() : dot;
        const std::string_view raw_label = raw.substr(pos, end - pos);
        auto encoded = detail::encode_idna_label(raw_label);
        if (!encoded || encoded->empty() || encoded->size() > 63 ||
            encoded->front() == '-' || encoded->back() == '-') {
            return std::nullopt;
        }
        for (char ch : *encoded) {
            const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
            if (!ok) {
                return std::nullopt;
            }
        }
        if (!out.empty()) {
            out.push_back('.');
        }
        last_start = out.size();
        out += *encoded;
        ++labels;
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
    }
    if (out.empty() || out.size() > 253) {
        return std::nullopt;
    }
    if ((require_multi_label && labels < 2) ||
        !(out[last_start] >= 'a' && out[last_start] <= 'z')) {
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> normalize_host(std::string_view raw) {
    raw = detail::trim_ws(raw);
    if (raw.empty() || raw.ends_with("..")) {
        return std::nullopt;
    }
    while (!raw.empty() && raw.back() == '.') {
        raw.remove_suffix(1);
    }
    if (raw.empty() || raw.size() > 253) {
        return std::nullopt;
    }
    const std::string buf(raw);
    char out[INET6_ADDRSTRLEN]{};
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, buf.c_str(), &a4) == 1 &&
        ::inet_ntop(AF_INET, &a4, out, sizeof(out))) {
        return std::string(out);
    }
    if (::inet_pton(AF_INET6, buf.c_str(), &a6) == 1 &&
        ::inet_ntop(AF_INET6, &a6, out, sizeof(out))) {
        return std::string(out);
    }
    return normalize_domain(raw, false);
}

DirectExceptionsResult parse_direct_exceptions(std::string_view text) {
    DirectExceptionsResult res;
    std::size_t pos = 0;
    std::size_t ln = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view line = detail::trim_ws(
            (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos));
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
        ++ln;
        if (line.empty() || line.front() == '#') {
            continue;
        }
        const auto parts = detail::split_ws(line);
        std::string dir = "direct";
        std::string_view tgt;
        if (parts.size() == 2) {
            dir = detail::lower_ascii(parts[0]);
            if (dir != "direct" && dir != "vpn" && dir != "default") {
                res.error = "line " + std::to_string(ln) + ": invalid direction";
                return res;
            }
            tgt = parts[1];
        } else if (parts.size() == 1) {
            tgt = parts[0];
        } else {
            res.error = "line " + std::to_string(ln) + ": expected '[direct|vpn|default] <target>'";
            return res;
        }
        IpInterval iv{};
        std::string canonical;
        if (parse_strict_v4_cidr(tgt, 8, iv, canonical)) {
            res.entries.push_back({std::move(dir), std::move(canonical), ExceptionKind::Cidr});
        } else if (auto dom = normalize_domain(tgt, true)) {
            res.entries.push_back({std::move(dir), std::move(*dom), ExceptionKind::Domain});
        } else {
            res.error = "line " + std::to_string(ln) + ": invalid domain or IPv4 CIDR";
            return res;
        }
    }
    res.ok = true;
    return res;
}

MergedPolicySets merge_ru_and_exceptions(
    std::span<const std::string> ru_prefixes,
    std::span<const DirectExceptionEntry> entries) {
    std::vector<IpInterval> direct_ivs;
    std::vector<IpInterval> vpn_ivs;
    for (const auto& raw : ru_prefixes) {
        IpInterval iv{};
        std::string c;
        if (parse_strict_v4_cidr(detail::trim_ws(raw), 1, iv, c)) {
            direct_ivs.push_back(iv);
        }
    }
    direct_ivs = coalesce_intervals(std::move(direct_ivs));

    MergedPolicySets out;
    auto erase_dom = [](std::vector<std::string>& v, std::string_view d) {
        std::erase(v, d);
    };
    auto add_dom = [](std::vector<std::string>& v, const std::string& d) {
        if (std::find(v.begin(), v.end(), d) == v.end()) {
            v.push_back(d);
        }
    };
    for (const auto& e : entries) {
        if (e.kind == ExceptionKind::Cidr) {
            IpInterval iv{};
            std::string c;
            if (!parse_strict_v4_cidr(e.value, 8, iv, c)) {
                continue;
            }
            if (e.direction == "direct") {
                vpn_ivs = subtract_interval(vpn_ivs, iv);
                direct_ivs.push_back(iv);
                direct_ivs = coalesce_intervals(std::move(direct_ivs));
            } else if (e.direction == "vpn") {
                direct_ivs = subtract_interval(direct_ivs, iv);
                vpn_ivs.push_back(iv);
                vpn_ivs = coalesce_intervals(std::move(vpn_ivs));
            } else {
                direct_ivs = subtract_interval(direct_ivs, iv);
                vpn_ivs = subtract_interval(vpn_ivs, iv);
            }
        } else {
            if (e.direction == "direct") {
                add_dom(out.direct_domains, e.value);
                erase_dom(out.vpn_domains, e.value);
            } else if (e.direction == "vpn") {
                add_dom(out.vpn_domains, e.value);
                erase_dom(out.direct_domains, e.value);
            } else {
                erase_dom(out.direct_domains, e.value);
                erase_dom(out.vpn_domains, e.value);
            }
        }
    }
    out.ru_bypass_v4 = intervals_to_cidrs(direct_ivs);
    out.vpn_override_v4 = intervals_to_cidrs(vpn_ivs);
    return out;
}
}  // namespace awgcore::policy
