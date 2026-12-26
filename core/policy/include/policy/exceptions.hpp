#pragma once
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "policy/policy.hpp"

namespace awgcore::policy {

enum class ExceptionKind : std::uint8_t { Domain, Cidr };

struct DirectExceptionEntry {
    std::string direction;  // "direct", "vpn", or "default"
    std::string value;      // canonical domain or IPv4 CIDR
    ExceptionKind kind{ExceptionKind::Domain};
};

struct DirectExceptionsResult {
    bool ok{false};
    std::vector<DirectExceptionEntry> entries;
    std::string error;
};

struct MergedPolicySets {
    std::vector<std::string> ru_bypass_v4;
    std::vector<std::string> vpn_override_v4;
    std::vector<std::string> direct_domains;
    std::vector<std::string> vpn_domains;
};

std::optional<std::string> normalize_domain(std::string_view raw, bool require_multi_label = true);
std::optional<std::string> normalize_host(std::string_view raw);
DirectExceptionsResult parse_direct_exceptions(std::string_view text);
MergedPolicySets merge_ru_and_exceptions(
    std::span<const std::string> ru_prefixes,
    std::span<const DirectExceptionEntry> entries);

}  // namespace awgcore::policy
