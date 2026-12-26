#include <gtest/gtest.h>
#include "policy/mode.hpp"

namespace {
using namespace awgcore::policy;

TEST(PolicyModeTest, NormalizesAllAliases) {
    EXPECT_EQ(normalize_split_mode("all"), "full");
    EXPECT_EQ(normalize_split_mode("FULL"), "full");
    EXPECT_EQ(normalize_split_mode(" all_traffic "), "full");
    EXPECT_EQ(normalize_split_mode("bypass-lan"), "bypass-lan");
    EXPECT_EQ(normalize_split_mode("bypass_lan"), "bypass-lan");
    EXPECT_EQ(normalize_split_mode("exclude"), "ru-bypass");
    EXPECT_EQ(normalize_split_mode("ru-bypass"), "ru-bypass");
    EXPECT_EQ(normalize_split_mode("ru_bypass"), "ru-bypass");
    EXPECT_EQ(normalize_split_mode("split_exclude"), "ru-bypass");
    EXPECT_EQ(normalize_split_mode("include"), "direct");
    EXPECT_EQ(normalize_split_mode("direct"), "direct");
    EXPECT_EQ(normalize_split_mode("split_include"), "direct");
    EXPECT_EQ(normalize_split_mode("policy"), "policy");
    EXPECT_EQ(normalize_split_mode(""), "policy");
    EXPECT_EQ(normalize_split_mode("unknown-mode"), "policy");
}

TEST(PolicyModeTest, EffectiveFlagsAndHorizonStandbyRelease) {
    EffectiveFlagsInput in;
    in.split_mode = "exclude";
    in.policy_default_mode = "direct";
    in.policy_ru_bypass_enabled = false;
    in.policy_kill_switch = true;
    in.policy_auto_home_horizon = true;
    in.tunnel_active = false;
    in.horizon_trusted = true;
    in.horizon_standby_home_gateway = true;

    const auto f = compute_effective_flags(in);
    EXPECT_EQ(f.split_mode, "ru-bypass");
    EXPECT_EQ(f.default_mode, "vpn");
    EXPECT_TRUE(f.ru_bypass);
    EXPECT_FALSE(f.kill_switch);
    EXPECT_TRUE(f.auto_home_horizon);

    in.horizon_standby_home_gateway = false;
    EXPECT_TRUE(compute_effective_flags(in).kill_switch);

    in.split_mode = "full";
    in.horizon_standby_home_gateway = true;
    in.tunnel_active = true;
    const auto f_full = compute_effective_flags(in);
    EXPECT_EQ(f_full.default_mode, "vpn");
    EXPECT_FALSE(f_full.ru_bypass);
    EXPECT_TRUE(f_full.kill_switch);
    EXPECT_FALSE(f_full.bypass_lan);

    in.split_mode = "bypass-lan";
    EXPECT_TRUE(compute_effective_flags(in).bypass_lan);

    in.split_mode = "include";
    const auto f_inc = compute_effective_flags(in);
    EXPECT_EQ(f_inc.default_mode, "direct");
    EXPECT_FALSE(f_inc.ru_bypass);
}
}  // namespace
