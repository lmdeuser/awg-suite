#include "ru_feed_priv.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include <set>
#include <sodium.h>

namespace awgcore::feed {
namespace detail {

std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool is_public_ipv4(std::uint32_t ip) noexcept {
    const std::uint32_t a = (ip >> 24U) & 0xFFU;
    if (a == 0U || a == 10U || a == 127U || a >= 224U) {
        return false;
    }
    if ((ip & 0xFFC00000U) == 0x64400000U || (ip & 0xFFFF0000U) == 0xA9FE0000U) {
        return false;
    }
    return (ip & 0xFFF00000U) != 0xAC100000U && (ip & 0xFFFF0000U) != 0xC0A80000U;
}

std::optional<ParsedCidr> parse_strict_v4_cidr(
    std::string_view raw,
    int min_pfx,
    int max_pfx,
    bool require_public) noexcept {
    const std::size_t slash = raw.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash >= INET_ADDRSTRLEN) {
        return std::nullopt;
    }
    char ip_buf[INET_ADDRSTRLEN]{};
    std::copy(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(slash), ip_buf);
    in_addr a4{};
    if (::inet_pton(AF_INET, ip_buf, &a4) != 1) {
        return std::nullopt;
    }
    const std::string_view ps = raw.substr(slash + 1);
    int pfx = -1;
    const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
    if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size() ||
        pfx < min_pfx || pfx > max_pfx) {
        return std::nullopt;
    }
    const std::uint32_t ip = ntohl(a4.s_addr);
    const std::uint32_t mask = (pfx == 0) ? 0U : (0xFFFFFFFFU << (32 - pfx));
    const std::uint32_t lo = ip & mask;
    if (lo != ip) {
        return std::nullopt;
    }
    const std::uint32_t hi = lo | (~mask);
    if (require_public && (!is_public_ipv4(lo) || !is_public_ipv4(hi))) {
        return std::nullopt;
    }
    char out[INET_ADDRSTRLEN]{};
    in_addr canon{};
    canon.s_addr = htonl(lo);
    if (::inet_ntop(AF_INET, &canon, out, sizeof(out)) == nullptr) {
        return std::nullopt;
    }
    return ParsedCidr{lo, hi, std::string(out) + "/" + std::to_string(pfx)};
}

std::vector<RuInterval> coalesce_intervals(std::vector<RuInterval> ivs) {
    if (ivs.empty()) {
        return ivs;
    }
    std::sort(ivs.begin(), ivs.end(), [](const RuInterval& a, const RuInterval& b) {
        return (a.first != b.first) ? (a.first < b.first) : (a.last < b.last);
    });
    std::vector<RuInterval> merged;
    merged.reserve(ivs.size());
    merged.push_back(ivs.front());
    for (std::size_t i = 1; i < ivs.size(); ++i) {
        auto& back = merged.back();
        if (static_cast<std::uint64_t>(ivs[i].first) <= static_cast<std::uint64_t>(back.last) + 1ULL) {
            if (ivs[i].last > back.last) {
                back.last = ivs[i].last;
            }
        } else {
            merged.push_back(ivs[i]);
        }
    }
    return merged;
}

std::vector<std::uint8_t> pack_intervals_be(const std::vector<RuInterval>& ivs) {
    std::vector<std::uint8_t> out;
    out.reserve(ivs.size() * 8U);
    auto push32 = [&](std::uint32_t v) {
        out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xFFU));
        out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
        out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
        out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    };
    for (const auto& iv : ivs) {
        push32(iv.first);
        push32(iv.last);
    }
    return out;
}

}  // namespace detail

namespace {

bool is_valid_utf8(std::string_view s) noexcept {
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80U) {
            ++i;
        } else if ((c & 0xE0U) == 0xC0U && i + 1 < s.size() &&
                   (static_cast<unsigned char>(s[i + 1]) & 0xC0U) == 0x80U && c >= 0xC2U) {
            i += 2;
        } else if ((c & 0xF0U) == 0xE0U && i + 2 < s.size() &&
                   (static_cast<unsigned char>(s[i + 1]) & 0xC0U) == 0x80U &&
                   (static_cast<unsigned char>(s[i + 2]) & 0xC0U) == 0x80U) {
            i += 3;
        } else if ((c & 0xF8U) == 0xF0U && i + 3 < s.size() &&
                   (static_cast<unsigned char>(s[i + 1]) & 0xC0U) == 0x80U &&
                   (static_cast<unsigned char>(s[i + 2]) & 0xC0U) == 0x80U &&
                   (static_cast<unsigned char>(s[i + 3]) & 0xC0U) == 0x80U && c <= 0xF4U) {
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

}  // namespace

std::string sha256_hex(std::span<const std::uint8_t> data) {
    (void)::sodium_init();
    unsigned char hash[crypto_hash_sha256_BYTES]{};
    ::crypto_hash_sha256(hash, data.data(), data.size());
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(crypto_hash_sha256_BYTES * 2U);
    for (unsigned char b : hash) {
        out.push_back(kHex[b >> 4U]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

UrlValidationResult validate_ru_feed_url(std::string_view url) {
    if (url.empty()) {
        return {false, {}, "RU feed URL is empty"};
    }
    for (unsigned char c : url) {
        if (std::isspace(c) || c < 0x20U || c == 0x7FU) {
            return {false, {}, "RU feed URL contains whitespace or control characters"};
        }
    }
    if (url.size() < 9 || url.substr(0, 8) != "https://") {
        return {false, {}, "RU feed URL must use https://"};
    }
    const std::string_view rest = url.substr(8);
    const std::size_t slash = rest.find_first_of("/?#");
    const std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    if (authority.empty() || authority.find('@') != std::string_view::npos) {
        return {false, {}, "RU feed URL must not contain userinfo"};
    }
    const std::size_t colon = authority.rfind(':');
    std::string_view host_sv = authority;
    if (colon != std::string_view::npos) {
        const std::string_view port_sv = authority.substr(colon + 1);
        if (port_sv != "443") {
            return {false, {}, "RU feed URL must use standard HTTPS port 443"};
        }
        host_sv = authority.substr(0, colon);
    }
    std::string host;
    host.reserve(host_sv.size());
    for (unsigned char c : host_sv) {
        host.push_back(static_cast<char>(std::tolower(c)));
    }
    if (host != "www.ipdeny.com" && host != "ipdeny.com") {
        return {false, {}, "RU feed host is not in allowlist"};
    }
    return {true, std::string(url), {}};
}

RuParseResult parse_and_validate_ru_prefixes(std::string_view raw_bytes, std::size_t min_prefixes) {
    RuParseResult out;
    if (raw_bytes.empty()) {
        out.error = "downloaded RU prefix table is empty";
        return out;
    }
    if (raw_bytes.size() > kRuFeedMaxBytes) {
        out.error = "downloaded RU prefix table exceeds 16 MiB";
        return out;
    }
    if (!is_valid_utf8(raw_bytes)) {
        out.error = "downloaded RU prefix table is not valid UTF-8";
        return out;
    }

    std::set<std::string> seen;
    std::vector<RuInterval> raw_ivs;
    std::size_t pos = 0;
    while (pos < raw_bytes.size()) {
        const std::size_t nl = raw_bytes.find('\n', pos);
        const std::string_view line = detail::trim_ws(
            (nl == std::string_view::npos) ? raw_bytes.substr(pos) : raw_bytes.substr(pos, nl - pos));
        pos = (nl == std::string_view::npos) ? raw_bytes.size() : nl + 1;
        if (line.empty() || line.front() == '#') {
            continue;
        }
        const auto parsed = detail::parse_strict_v4_cidr(
            line, kRuFeedMinPrefixLen, kRuFeedMaxPrefixLen, true);
        if (!parsed) {
            out.error = "download rejected: invalid prefix " + std::string(line);
            return out;
        }
        if (seen.insert(parsed->canonical).second) {
            raw_ivs.push_back({parsed->first, parsed->last});
        }
    }

    if (seen.size() < min_prefixes) {
        out.error = "download rejected: prefix count below minimum";
        return out;
    }
    out.cidrs.assign(seen.begin(), seen.end());
    out.intervals = std::move(raw_ivs);
    out.ok = true;
    return out;
}

}  // namespace awgcore::feed
