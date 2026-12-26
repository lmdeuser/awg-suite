#pragma once
#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::horizon::detail {

inline std::string_view trim_ws(std::string_view s) noexcept {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

inline std::string lower_str(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline std::vector<std::string_view> split_list(std::string_view s) {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (std::isspace(static_cast<unsigned char>(s[i])) || s[i] == ',')) {
            ++i;
        }
        const std::size_t start = i;
        while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i])) && s[i] != ',') {
            ++i;
        }
        if (i > start) {
            out.push_back(s.substr(start, i - start));
        }
    }
    return out;
}

inline std::optional<std::string> normalize_ip(std::string_view raw) {
    const std::string buf(trim_ws(raw));
    if (buf.empty() || buf.size() >= INET6_ADDRSTRLEN) {
        return std::nullopt;
    }
    in_addr a4{};
    char out[INET6_ADDRSTRLEN]{};
    if (::inet_pton(AF_INET, buf.c_str(), &a4) == 1 &&
        ::inet_ntop(AF_INET, &a4, out, sizeof(out)) != nullptr) {
        return std::string(out);
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, buf.c_str(), &a6) == 1 &&
        ::inet_ntop(AF_INET6, &a6, out, sizeof(out)) != nullptr) {
        return std::string(out);
    }
    return std::nullopt;
}

inline std::optional<std::string> normalize_cidr(std::string_view tok) {
    const std::size_t slash = tok.find('/');
    const std::string_view ip_sv = (slash == std::string_view::npos) ? tok : tok.substr(0, slash);
    const std::string ip_buf(ip_sv);
    if (ip_buf.empty() || ip_buf.size() >= INET6_ADDRSTRLEN) {
        return std::nullopt;
    }
    in_addr a4{};
    char out[INET6_ADDRSTRLEN]{};
    if (::inet_pton(AF_INET, ip_buf.c_str(), &a4) == 1) {
        int pfx = 32;
        if (slash != std::string_view::npos) {
            const std::string_view ps = tok.substr(slash + 1);
            const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
            if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size() || pfx < 0 || pfx > 32) {
                return std::nullopt;
            }
        }
        const std::uint32_t mask = (pfx == 0) ? 0U : (0xFFFFFFFFU << (32 - pfx));
        a4.s_addr = htonl(ntohl(a4.s_addr) & mask);
        if (::inet_ntop(AF_INET, &a4, out, sizeof(out)) == nullptr) {
            return std::nullopt;
        }
        return std::string(out) + "/" + std::to_string(pfx);
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, ip_buf.c_str(), &a6) == 1) {
        int pfx = 128;
        if (slash != std::string_view::npos) {
            const std::string_view ps = tok.substr(slash + 1);
            const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
            if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size() || pfx < 0 || pfx > 128) {
                return std::nullopt;
            }
        }
        for (int i = 0; i < 16; ++i) {
            const int rem = pfx - i * 8;
            if (rem <= 0) {
                a6.s6_addr[i] = 0;
            } else if (rem < 8) {
                a6.s6_addr[i] &= static_cast<std::uint8_t>(0xFFU << (8 - rem));
            }
        }
        if (::inet_ntop(AF_INET6, &a6, out, sizeof(out)) == nullptr) {
            return std::nullopt;
        }
        return std::string(out) + "/" + std::to_string(pfx);
    }
    return std::nullopt;
}

}  // namespace awgcore::horizon::detail
