#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "feed/ru_feed.hpp"

namespace awgcore::feed::detail {

struct ParsedCidr {
    std::uint32_t first{0};
    std::uint32_t last{0};
    std::string canonical;
};

std::string_view trim_ws(std::string_view sv) noexcept;
bool is_public_ipv4(std::uint32_t ip) noexcept;
std::optional<ParsedCidr> parse_strict_v4_cidr(
    std::string_view raw,
    int min_pfx,
    int max_pfx,
    bool require_public) noexcept;
std::vector<RuInterval> coalesce_intervals(std::vector<RuInterval> ivs);
std::vector<std::uint8_t> pack_intervals_be(const std::vector<RuInterval>& ivs);

}  // namespace awgcore::feed::detail
