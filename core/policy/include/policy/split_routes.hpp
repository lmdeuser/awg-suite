#pragma once
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "policy/policy.hpp"

namespace awgcore::policy {

struct ParsedSplitRoutes {
    std::vector<std::string> extra_vpn_override_v4;
    std::vector<std::string> profile_split_v4;
    std::vector<std::string> profile_split_v6;
    std::vector<Network> extra_vpn_nets_v4;
    std::vector<Network> profile_split_nets_v4;
};

// Parse profile split_routes entries (`[direct|vpn] <cidr>`) with parity to
// nm-amneziawg daemon.py:_parse_profile_split_routes.
ParsedSplitRoutes parse_profile_split_routes(
    std::span<const std::string_view> raw_routes,
    std::string_view default_mode = "vpn");

ParsedSplitRoutes parse_profile_split_routes_text(
    std::string_view text,
    std::string_view default_mode = "vpn");

}  // namespace awgcore::policy
