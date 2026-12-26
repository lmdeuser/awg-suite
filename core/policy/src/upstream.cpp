#include "policy/config.hpp"
#include "parse_util.hpp"
#include <arpa/inet.h>

namespace awgcore::policy {
namespace {

bool is_valid_sni(std::string_view raw, std::string& out) {
    raw = detail::trim_ws(raw);
    while (!raw.empty() && raw.back() == '.') {
        raw.remove_suffix(1);
    }
    if (raw.empty() || raw.size() > 253 || raw.find('.') == std::string_view::npos) {
        return false;
    }
    out.clear();
    out.reserve(raw.size());
    std::size_t pos = 0;
    while (pos <= raw.size()) {
        const std::size_t dot = raw.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? raw.size() : dot;
        const std::size_t len = end - pos;
        if (len == 0 || len > 63 || raw[pos] == '-' || raw[end - 1] == '-') {
            return false;
        }
        if (!out.empty()) {
            out.push_back('.');
        }
        for (std::size_t i = pos; i < end; ++i) {
            const unsigned char ch = static_cast<unsigned char>(
                std::tolower(static_cast<unsigned char>(raw[i])));
            const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
            if (!ok) {
                return false;
            }
            out.push_back(static_cast<char>(ch));
        }
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
    }
    const std::size_t last_dot = out.rfind('.');
    return last_dot != std::string::npos &&
           last_dot + 1 < out.size() &&
           out[last_dot + 1] >= 'a' && out[last_dot + 1] <= 'z';
}

bool is_non_routable_v4(std::uint32_t ip) noexcept {
    const std::uint32_t first_octet = ip >> 24U;
    if (first_octet == 0U || first_octet == 127U || first_octet >= 224U) {
        return true;
    }
    return (ip & 0xFFFF0000U) == 0xA9FE0000U || ip == 0xFFFFFFFFU;
}

bool is_non_routable_v6(const in6_addr& addr) noexcept {
    bool zero_prefix = true;
    for (int i = 0; i < 15; ++i) {
        zero_prefix = zero_prefix && (addr.s6_addr[i] == 0);
    }
    if (zero_prefix && (addr.s6_addr[15] == 0 || addr.s6_addr[15] == 1)) {
        return true;
    }
    return addr.s6_addr[0] == 0xFF ||
           (addr.s6_addr[0] == 0xFE && (addr.s6_addr[1] & 0xC0U) == 0x80U);
}

}  // namespace

std::string DotUpstream::to_unbound_addr() const {
    std::string out = ip;
    if (port.has_value()) {
        out += "@";
        out += std::to_string(*port);
    }
    if (!tls_sni.empty()) {
        out += "#";
        out += tls_sni;
    }
    return out;
}

std::optional<DotUpstream> parse_upstream_spec(std::string_view raw, std::string* err) {
    auto fail = [&](std::string msg) -> std::optional<DotUpstream> {
        if (err) {
            *err = std::move(msg);
        }
        return std::nullopt;
    };
    const std::string_view tok = detail::trim_ws(raw);
    if (tok.empty() || detail::has_ws_or_ctrl(tok)) {
        return fail("invalid DNS upstream");
    }

    const std::size_t hash = tok.find('#');
    const std::string_view addr_port = (hash == std::string_view::npos) ? tok : tok.substr(0, hash);
    std::string sni;
    if (hash != std::string_view::npos && !is_valid_sni(tok.substr(hash + 1), sni)) {
        return fail("invalid DoT TLS SNI");
    }

    const std::size_t at = addr_port.find('@');
    std::string_view ip_sv = (at == std::string_view::npos) ? addr_port : addr_port.substr(0, at);
    if (ip_sv.size() > 2 && ip_sv.front() == '[' && ip_sv.back() == ']') {
        ip_sv = ip_sv.substr(1, ip_sv.size() - 2);
    }

    std::optional<std::uint16_t> port;
    if (at != std::string_view::npos) {
        int pv = 0;
        if (!detail::parse_int_range(addr_port.substr(at + 1), 1, 65535, pv)) {
            return fail("invalid port in DNS upstream");
        }
        port = static_cast<std::uint16_t>(pv);
    } else if (!sni.empty()) {
        port = 853;
    }

    if (ip_sv.empty() || ip_sv.size() >= INET6_ADDRSTRLEN) {
        return fail("invalid DNS upstream IP");
    }
    std::string ip_buf(ip_sv);
    char out_buf[INET6_ADDRSTRLEN]{};
    in_addr a4{};
    if (::inet_pton(AF_INET, ip_buf.c_str(), &a4) == 1) {
        if (is_non_routable_v4(ntohl(a4.s_addr)) || !::inet_ntop(AF_INET, &a4, out_buf, sizeof(out_buf))) {
            return fail("non-routable IPv4 upstream");
        }
        return DotUpstream{out_buf, port, std::move(sni)};
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, ip_buf.c_str(), &a6) == 1) {
        if (is_non_routable_v6(a6) || !::inet_ntop(AF_INET6, &a6, out_buf, sizeof(out_buf))) {
            return fail("non-routable IPv6 upstream");
        }
        return DotUpstream{out_buf, port, std::move(sni)};
    }
    return fail("invalid DNS upstream IP");
}

std::optional<std::string> validate_unbound_user(std::string_view raw, std::string* err) {
    auto fail = [&](std::string msg) -> std::optional<std::string> {
        if (err) {
            *err = std::move(msg);
        }
        return std::nullopt;
    };
    const std::string_view s = detail::trim_ws(raw);
    if (s.empty()) {
        return fail("unbound_user must not be empty");
    }
    if (std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c); })) {
        std::uint64_t uid = 0;
        const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), uid, 10);
        if (ec != std::errc{} || ptr != s.data() + s.size() || uid > 4294967294ULL) {
            return fail("unbound_user UID out of range");
        }
        return std::to_string(uid);
    }
    if (s.size() > 32 || !((s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) {
        return fail("invalid unbound_user");
    }
    for (char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) {
            return fail("invalid unbound_user");
        }
    }
    return std::string(s);
}

}  // namespace awgcore::policy
