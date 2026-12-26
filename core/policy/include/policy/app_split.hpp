#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "policy/policy.hpp"

namespace awgcore::policy {

struct AppSplitEntry {
    ports::Direction direction{ports::Direction::Direct};
    std::string target;      // Android package name or unit/cgroup target
    bool is_cgroup_path{false};
};

struct AppSplitParseResult {
    bool ok{false};
    std::vector<AppSplitEntry> rules;
    std::string error;
};

struct ResolvedAppRules {
    std::vector<AppRule> rules;
    std::vector<std::string> warnings;
};

bool is_valid_android_package(std::string_view pkg) noexcept;
std::optional<std::pair<std::string, bool>> normalize_app_target(std::string_view raw, std::string* err = nullptr);
AppSplitParseResult parse_app_split(std::string_view text);
std::vector<AppSplitEntry> parse_profile_split_apps(
    std::span<const std::string_view> raw_apps,
    std::string_view default_mode = "vpn");
std::vector<AppSplitEntry> merge_app_split_rules(
    std::span<const AppSplitEntry> file_rules,
    std::span<const AppSplitEntry> profile_rules);
ResolvedAppRules resolve_app_rules_to_uids(
    std::span<const AppSplitEntry> rules,
    const std::function<std::optional<std::int32_t>(std::string_view)>& lookup_uid);

}  // namespace awgcore::policy
