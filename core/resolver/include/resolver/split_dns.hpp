#pragma once
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "resolver/forward.hpp"

namespace awgcore::resolver {
inline constexpr std::array<std::string_view, 14> FORBIDDEN_SPLIT_ZONES{{
    "ru", "su", "xn--p1ai", "com.ru", "net.ru", "org.ru", "pp.ru",
    "msk.ru", "spb.ru", "gov.ru", "mil.ru", "edu.ru", "ac.ru", "int.ru"}};
inline constexpr std::array<std::string_view, 2> DEFAULT_SPLIT_UPSTREAMS{{
    "77.88.8.8@853#common.dot.dns.yandex.net",
    "77.88.8.1@853#common.dot.dns.yandex.net"}};
struct SplitDnsConfig { std::vector<DotUpstream> upstreams; std::vector<std::string> domains; };
struct SplitDnsParseResult { bool ok{false}; SplitDnsConfig config; std::string error; };
bool is_forbidden_split_zone(std::string_view zone) noexcept;
std::optional<std::string> normalize_split_domain(std::string_view value);
SplitDnsParseResult parse_split_dns(std::string_view text);
std::string render_split_dns_conf(const SplitDnsConfig& cfg);
std::string render_split_dns_include(const SplitDnsConfig& cfg, bool dot_enabled = true);
}  // namespace awgcore::resolver
