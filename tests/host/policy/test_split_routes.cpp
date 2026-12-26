#include <gtest/gtest.h>
#include <array>
#include "policy/split_routes.hpp"

namespace {
using namespace awgcore::policy;

TEST(PolicySplitRoutesTest, ParsesVpnDefaultAndPromotesExplicitVpn) {
    const std::array<std::string_view, 7> raw = {
        "198.51.100.7/24",
        "vpn 203.0.113.5/24",
        "direct 192.0.2.10/32",
        "0.0.0.0/0",
        "bad-cidr",
        "2001:db8::1/64",
        "vpn 2001:db8:1::/48",
    };
    const auto res = parse_profile_split_routes(raw, "vpn");
    ASSERT_EQ(res.extra_vpn_override_v4.size(), 1U);
    EXPECT_EQ(res.extra_vpn_override_v4[0], "203.0.113.0/24");
    ASSERT_EQ(res.profile_split_v4.size(), 2U);
    EXPECT_EQ(res.profile_split_v4[0], "198.51.100.0/24");
    EXPECT_EQ(res.profile_split_v4[1], "192.0.2.10/32");
    ASSERT_EQ(res.profile_split_v6.size(), 1U);
    EXPECT_EQ(res.profile_split_v6[0], "2001:db8::/64");
}

TEST(PolicySplitRoutesTest, ParsesDirectDefaultAndSkipsRedundantDirect) {
    const auto res = parse_profile_split_routes_text(
        "198.51.100.0/24, direct 192.0.2.0/24\nvpn 203.0.113.0/24\n::/0\n",
        "direct");
    EXPECT_TRUE(res.extra_vpn_override_v4.empty());
    ASSERT_EQ(res.profile_split_v4.size(), 2U);
    EXPECT_EQ(res.profile_split_v4[0], "198.51.100.0/24");
    EXPECT_EQ(res.profile_split_v4[1], "203.0.113.0/24");
    EXPECT_TRUE(res.profile_split_v6.empty());
}
}  // namespace
