#pragma once
#include <optional>
#include <string>
#include <string_view>

namespace awgcore::policy {

struct EffectiveFlagsInput {
    std::string_view split_mode{"policy"};
    std::string_view policy_default_mode{"vpn"};
    bool policy_ru_bypass_enabled{false};
    bool policy_kill_switch{false};
    bool policy_auto_home_horizon{false};
    std::optional<bool> kill_switch_override{};
    std::optional<bool> auto_home_horizon_override{};
    bool tunnel_active{false};
    bool horizon_trusted{false};
    bool horizon_standby_home_gateway{false};
};

struct EffectiveFlags {
    std::string split_mode{"policy"};
    std::string default_mode{"vpn"};
    bool ru_bypass{false};
    bool kill_switch{false};
    bool auto_home_horizon{false};
    bool bypass_lan{true};
};

// Normalize split_mode token using _SPLIT_MODE_ALIASES parity with nm-amneziawg.
std::string_view normalize_split_mode(std::string_view raw) noexcept;

// Compute effective runtime routing flags from policy.conf, overrides, and horizon standby.
EffectiveFlags compute_effective_flags(const EffectiveFlagsInput& in) noexcept;

}  // namespace awgcore::policy
