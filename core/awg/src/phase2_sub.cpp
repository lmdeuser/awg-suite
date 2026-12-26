#include "phase2_priv.hpp"
#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include <cstring>

namespace awgcore::awg::detail {

bool has_ctrl(std::string_view sv) noexcept {
    for (unsigned char c : sv) if (c < 0x20U || c == 0x7FU) return true;
    return false;
}

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) sv.remove_suffix(1);
    return sv;
}

int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool percent_decode(std::string_view in, std::string& out) {
    out.clear();
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%') {
            if (i + 2U >= in.size()) return false;
            const int hi = hex_val(in[i + 1U]);
            const int lo = hex_val(in[i + 2U]);
            if (hi < 0 || lo < 0) return false;
            const unsigned char b = static_cast<unsigned char>((hi << 4) | lo);
            if (b < 0x20U || b == 0x7FU) return false;
            out.push_back(static_cast<char>(b));
            i += 2U;
        } else {
            const unsigned char b = static_cast<unsigned char>(in[i]);
            if (b < 0x20U || b == 0x7FU) return false;
            out.push_back(in[i]);
        }
    }
    return true;
}

bool base64_decode_any(std::string_view in, std::string& out) {
    out.clear();
    std::string clean;
    clean.reserve(in.size());
    for (char c : in) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        clean.push_back(c);
    }
    if (clean.empty()) return false;
    while (clean.size() % 4U != 0U) clean.push_back('=');
    out.reserve((clean.size() / 4U) * 3U);
    auto dec = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        return -1;
    };
    for (std::size_t i = 0; i < clean.size(); i += 4U) {
        const int a = dec(clean[i]);
        const int b = dec(clean[i + 1U]);
        const bool p2 = (clean[i + 2U] == '=');
        const bool p3 = (clean[i + 3U] == '=');
        const int c = p2 ? 0 : dec(clean[i + 2U]);
        const int d = p3 ? 0 : dec(clean[i + 3U]);
        if (a < 0 || b < 0 || c < 0 || d < 0 || (p2 && !p3)) return false;
        if ((p2 || p3) && (i + 4U != clean.size())) return false;
        out.push_back(static_cast<char>((a << 2) | (b >> 4)));
        if (!p2) out.push_back(static_cast<char>(((b & 0x0F) << 4) | (c >> 2)));
        if (!p3) out.push_back(static_cast<char>(((c & 0x03) << 6) | d));
    }
    return true;
}

bool parse_port(std::string_view s, std::uint16_t& port) noexcept {
    if (s.empty() || s.size() > 5U) return false;
    for (char c : s) if (c < '0' || c > '9') return false;
    unsigned v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 10);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v < 1U || v > 65535U) return false;
    port = static_cast<std::uint16_t>(v);
    return true;
}

}  // namespace awgcore::awg::detail

namespace awgcore::awg {
namespace {

using namespace detail;
constexpr std::size_t kMaxUriLen = 8192U;
constexpr std::size_t kMaxSubPayloadBytes = 1024U * 1024U;
constexpr std::size_t kMaxSubEntries = 256U;

bool is_private_or_special_host(std::string_view host_in) {
    const std::string h = lower_ascii(host_in);
    if (h.empty() || h.size() > 253U || h.front() == '.' || h.back() == '.') return true;
    if (h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal")) return true;
    in_addr a4{};
    if (::inet_pton(AF_INET, h.c_str(), &a4) == 1) {
        const std::uint32_t ip = ntohl(a4.s_addr);
        const std::uint32_t a = ip >> 24U;
        if (a == 0U || a == 10U || a == 127U || a >= 224U) return true;
        if ((ip & 0xFFC00000U) == 0x64400000U) return true;  // 100.64/10
        if ((ip & 0xFFFF0000U) == 0xA9FE0000U) return true;  // 169.254/16
        if ((ip & 0xFFF00000U) == 0xAC100000U) return true;  // 172.16/12
        if ((ip & 0xFFFF0000U) == 0xC0A80000U) return true;  // 192.168/16
        return false;
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, h.c_str(), &a6) == 1) {
        static constexpr unsigned char kZero12[12]{};
        static constexpr unsigned char kV4Map[12]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        static constexpr unsigned char kSiit[12]{0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0};
        static constexpr unsigned char kNat64[12]{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
        static constexpr unsigned char kDiscard[8]{0x01, 0x00, 0, 0, 0, 0, 0, 0};
        if (std::memcmp(a6.s6_addr, kZero12, 12) == 0) return true;  // ::, ::1, ::/96 IPv4-compat
        if (std::memcmp(a6.s6_addr, kV4Map, 12) == 0) return true;   // ::ffff:0:0/96
        if (std::memcmp(a6.s6_addr, kSiit, 12) == 0) return true;    // ::ffff:0:0:0/96
        if (std::memcmp(a6.s6_addr, kNat64, 12) == 0) return true;   // 64:ff9b::/96
        if (std::memcmp(a6.s6_addr, kDiscard, 8) == 0) return true;  // 100::/64
        if ((a6.s6_addr[0] & 0xFEU) == 0xFCU) return true;           // fc00::/7
        if (a6.s6_addr[0] == 0xFEU && (a6.s6_addr[1] & 0xC0U) == 0x80U) return true;  // fe80::/10
        if (a6.s6_addr[0] == 0xFEU && (a6.s6_addr[1] & 0xC0U) == 0xC0U) return true;  // fec0::/10
        if (a6.s6_addr[0] == 0xFFU) return true;                     // ff00::/8
        return false;
    }
    if (h.find(':') != std::string::npos || h.find('.') == std::string::npos) return true;
    std::string_view last_label;
    std::size_t pos = 0;
    while (pos < h.size()) {
        const std::size_t dot = h.find('.', pos);
        const std::string_view lbl = (dot == std::string::npos) ? std::string_view(h).substr(pos)
                                                                : std::string_view(h).substr(pos, dot - pos);
        if (lbl.empty() || lbl.size() > 63U || lbl.front() == '-' || lbl.back() == '-') return true;
        for (char c : lbl) {
            if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-') return true;
        }
        last_label = lbl;
        if (dot == std::string::npos) break;
        pos = dot + 1U;
    }
    bool all_digits = !last_label.empty();
    for (char c : last_label) if (!std::isdigit(static_cast<unsigned char>(c))) all_digits = false;
    bool hex_prefixed = last_label.size() > 2U && last_label[0] == '0' && last_label[1] == 'x';
    if (hex_prefixed) {
        for (std::size_t i = 2U; i < last_label.size(); ++i) if (hex_val(last_label[i]) < 0) hex_prefixed = false;
    }
    return all_digits || hex_prefixed;
}

}  // namespace

SubscriptionUrlCheck validate_subscription_url(std::string_view raw_url) {
    const std::string_view u = trim_ws(raw_url);
    if (u.size() < 12U || u.size() > 2048U || has_ctrl(u)) return {false, "", "", "invalid_url_bounds"};
    for (char c : u) if (c == ' ' || c == '\t') return {false, "", "", "whitespace_in_url"};
    if (!u.starts_with("https://")) return {false, "", "", "https_required"};
    const std::string_view rest = u.substr(8U);
    const std::size_t slash = rest.find_first_of("/?#");
    const std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0U, slash);
    if (authority.empty() || authority.find('@') != std::string_view::npos) {
        return {false, "", "", "userinfo_forbidden"};
    }
    std::string host;
    if (authority.front() == '[') {
        const std::size_t rb = authority.find(']');
        if (rb == std::string_view::npos) return {false, "", "", "invalid_ipv6_host"};
        host.assign(authority.substr(1U, rb - 1U));
        if (rb + 1U < authority.size()) {
            std::uint16_t p = 0;
            if (authority[rb + 1U] != ':' || !parse_port(authority.substr(rb + 2U), p)) return {false, "", "", "invalid_url_port"};
        }
    } else {
        const std::size_t col = authority.find(':');
        if (col != std::string_view::npos) {
            std::uint16_t p = 0;
            if (!parse_port(authority.substr(col + 1U), p)) return {false, "", "", "invalid_url_port"};
            host.assign(authority.substr(0U, col));
        } else {
            host.assign(authority);
        }
    }
    if (is_private_or_special_host(host)) return {false, "", "", "private_or_invalid_host"};
    return {true, std::string(u), lower_ascii(host), ""};
}

SubscriptionImportResult parse_subscription_payload(std::string_view raw_payload) {
    if (raw_payload.empty() || raw_payload.size() > kMaxSubPayloadBytes) {
        return {false, {}, 0, "invalid_payload_size"};
    }
    const std::string_view trimmed = trim_ws(raw_payload);
    std::string decoded;
    std::string_view text = trimmed;
    if (trimmed.find("://") == std::string_view::npos) {
        if (!base64_decode_any(trimmed, decoded) || decoded.find("://") == std::string_view::npos) {
            return {false, {}, 0, "unreadable_subscription_payload"};
        }
        text = decoded;
    }
    SubscriptionImportResult res;
    for (std::size_t pos = 0; pos < text.size() && res.entries.size() < kMaxSubEntries;) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view line = trim_ws((nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos));
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1U;
        if (line.empty() || line.front() == '#') continue;
        const std::size_t sep = line.find("://");
        if (sep == std::string_view::npos) { ++res.skipped; continue; }
        const std::string scheme = lower_ascii(line.substr(0U, sep));
        if (scheme == "vless" || scheme == "ss" || scheme == "trojan") {
            const auto pr = parse_phase2_uri(line);
            if (pr.ok) res.entries.push_back({std::string(line), scheme, pr.spec.label});
            else ++res.skipped;
        } else if (scheme == "vpn") {
            if (!has_ctrl(line) && line.size() <= kMaxUriLen) res.entries.push_back({std::string(line), "vpn", ""});
            else ++res.skipped;
        } else {
            ++res.skipped;
        }
    }
    res.ok = !res.entries.empty();
    if (!res.ok) res.error = "no_supported_entries";
    return res;
}

}  // namespace awgcore::awg
