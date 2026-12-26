#include <gtest/gtest.h>
#include <string>
#include "awg/double_vpn.hpp"

namespace {
using namespace awgcore::awg;

const std::string kHop1Uapi =
    "private_key=1111111111111111111111111111111111111111111111111111111111111111\n"
    "public_key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
    "endpoint=198.51.100.10:51820\n"
    "allowed_ip=0.0.0.0/0\n";

const std::string kHop2Uapi =
    "private_key=2222222222222222222222222222222222222222222222222222222222222222\n"
    "public_key=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    "endpoint=203.0.113.20:51821\n"
    "allowed_ip=0.0.0.0/0\n";

TEST(DoubleVpnTest, ComputesInnerMtuMssEnforcesDistinctKeysAndNeverLeaksSecrets) {
    const auto p = plan_double_vpn(kHop1Uapi, kHop2Uapi, 1280U, "NL", "CH");
    ASSERT_TRUE(p.ok) << p.error;
    EXPECT_EQ(p.hop1_mtu, 1280U);
    EXPECT_EQ(p.hop2_inner_mtu, 1200U);
    EXPECT_EQ(p.inner_mss_clamp, 1160U);
    EXPECT_TRUE(p.dual_keys_distinct);
    EXPECT_EQ(p.hop1_country, "NL");
    EXPECT_EQ(p.hop2_country, "CH");

    // Floor at 576 inner MTU when outer MTU is small.
    const auto small = plan_double_vpn(kHop1Uapi, kHop2Uapi, 620U, "NL", "CH");
    ASSERT_TRUE(small.ok);
    EXPECT_EQ(small.hop2_inner_mtu, 576U);
    EXPECT_EQ(small.inner_mss_clamp, 536U);

    // JSON output must never expose private keys.
    const std::string js = double_vpn_plan_to_json(p);
    EXPECT_NE(js.find("\"hop2_inner_mtu\":1200"), std::string::npos);
    EXPECT_NE(js.find("\"inner_mss_clamp\":1160"), std::string::npos);
    EXPECT_EQ(js.find("1111111111111111"), std::string::npos);
    EXPECT_EQ(js.find("2222222222222222"), std::string::npos);

    // Revocation plan revokes hop2 then hop1.
    const auto rev = build_double_vpn_revocation_plan(p);
    ASSERT_EQ(rev.countries_to_revoke.size(), 2U);
    EXPECT_EQ(rev.countries_to_revoke[0], "CH");
    EXPECT_EQ(rev.countries_to_revoke[1], "NL");
    EXPECT_TRUE(rev.clear_cached_configs);
    ASSERT_GE(rev.teardown_steps.size(), 4U);
    EXPECT_EQ(rev.teardown_steps[0], "hop2_down");
    EXPECT_EQ(rev.teardown_steps[1], "hop1_down");
}

TEST(DoubleVpnTest, RejectsSharedPrivateKeysSameEndpointOrMalformedUapi) {
    // Same private key must be rejected.
    const std::string dup_key =
        "private_key=1111111111111111111111111111111111111111111111111111111111111111\n"
        "public_key=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n"
        "endpoint=203.0.113.21:51820\n";
    EXPECT_FALSE(plan_double_vpn(kHop1Uapi, dup_key, 1280U, "NL", "DE").ok);

    // Same endpoint must be rejected.
    const std::string dup_ep =
        "private_key=3333333333333333333333333333333333333333333333333333333333333333\n"
        "public_key=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n"
        "endpoint=198.51.100.10:51820\n";
    EXPECT_FALSE(plan_double_vpn(kHop1Uapi, dup_ep, 1280U, "NL", "DE").ok);

    // Missing private key or bad key length rejected.
    EXPECT_FALSE(plan_double_vpn("endpoint=198.51.100.10:51820\n", kHop2Uapi, 1280U).ok);
}

}  // namespace
