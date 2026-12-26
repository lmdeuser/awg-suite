#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::awg {

constexpr std::uint16_t kDefaultOuterMtu = 1280U;
constexpr std::uint16_t kDoubleVpnOverhead = 80U;
constexpr std::uint16_t kMinInnerMtu = 576U;

struct DoubleVpnPlan {
    bool ok{false};
    std::string error;
    std::uint16_t hop1_mtu{kDefaultOuterMtu};
    std::uint16_t hop2_inner_mtu{1200U};
    std::uint16_t inner_mss_clamp{1160U};
    std::string hop1_country;
    std::string hop2_country;
    std::string hop1_endpoint;
    std::string hop2_endpoint;
    bool dual_keys_distinct{false};
};

struct DoubleVpnRevocationPlan {
    std::vector<std::string> countries_to_revoke;
    std::vector<std::string> teardown_steps;
    bool clear_cached_configs{true};
};

DoubleVpnPlan plan_double_vpn(
    std::string_view hop1_uapi,
    std::string_view hop2_uapi,
    std::uint16_t hop1_mtu = kDefaultOuterMtu,
    std::string_view hop1_country = "",
    std::string_view hop2_country = "");

DoubleVpnRevocationPlan build_double_vpn_revocation_plan(const DoubleVpnPlan& plan);
std::string double_vpn_plan_to_json(const DoubleVpnPlan& plan);

}  // namespace awgcore::awg
