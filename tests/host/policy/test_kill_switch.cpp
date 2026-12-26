#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "fakes.hpp"
#include "policy/kill_switch.hpp"

namespace {
using namespace awgcore::policy;
using awgcore::ports::Direction;

TEST(KillSwitchTest, PauseLeaseRespectsBoundsExpiryAndResume) {
    awgcore::fakes::FakeClock clk;
    clk.mono = 10000;
    PauseLease lease(clk);
    EXPECT_FALSE(lease.is_paused());
    EXPECT_EQ(lease.remaining_sec(), 0);

    // Default / valid TTL 300s.
    lease.start_pause(300);
    EXPECT_TRUE(lease.is_paused());
    EXPECT_EQ(lease.remaining_sec(), 300);

    clk.mono = 160000;
    EXPECT_TRUE(lease.is_paused());
    EXPECT_EQ(lease.remaining_sec(), 150);

    clk.mono = 310000;
    EXPECT_FALSE(lease.is_paused());
    EXPECT_EQ(lease.remaining_sec(), 0);

    // Clamp below min (10s) and above max (86400s).
    lease.start_pause(1);
    EXPECT_EQ(lease.remaining_sec(), kMinPauseTtlSec);
    lease.resume();
    EXPECT_FALSE(lease.is_paused());

    lease.start_pause(999999);
    EXPECT_EQ(lease.remaining_sec(), kMaxPauseTtlSec);
    lease.resume();
    EXPECT_FALSE(lease.is_paused());
}

TEST(KillSwitchTest, LockdownSafeKillSwitchPauseAndStandbyRelease) {
    KillSwitchInput in;
    in.kill_switch_configured = true;
    in.lockdown_enabled = true;
    in.tunnel_active = true;

    const auto active = evaluate_kill_switch(in);
    EXPECT_FALSE(active.blocking);
    EXPECT_FALSE(active.direct_passthrough);

    // Tunnel down without pause or standby -> fail-closed blocking.
    in.tunnel_active = false;
    const auto down = evaluate_kill_switch(in);
    EXPECT_TRUE(down.blocking);
    EXPECT_FALSE(down.direct_passthrough);
    EXPECT_EQ(down.reason, "kill_switch_active");

    // Pause active under lockdown -> in-process direct passthrough, NOT blocking.
    in.pause_active = true;
    const auto paused = evaluate_kill_switch(in);
    EXPECT_FALSE(paused.blocking);
    EXPECT_TRUE(paused.direct_passthrough);
    EXPECT_EQ(paused.reason, "pause_passthrough");

    // Horizon standby release -> direct passthrough even when kill switch is on.
    in.pause_active = false;
    in.horizon_standby = true;
    const auto standby = evaluate_kill_switch(in);
    EXPECT_FALSE(standby.blocking);
    EXPECT_TRUE(standby.direct_passthrough);
    EXPECT_EQ(standby.reason, "horizon_standby_release");
}

TEST(KillSwitchTest, L4PerAppFirewallEnforcesActionAndWifiCellularToggles) {
    const std::string json =
        "[{\"uid\":10100,\"action\":\"block\",\"wifi\":true,\"cellular\":true},"
        "{\"uid\":10101,\"action\":\"allow\",\"wifi\":true,\"cellular\":false},"
        "{\"uid\":10102,\"action\":\"direct\",\"wifi\":false,\"cellular\":true},"
        "{\"uid\":10103,\"action\":\"vpn\",\"wifi\":true,\"cellular\":true}]";
    const auto rules = parse_app_firewall_json(json);
    ASSERT_EQ(rules.size(), 4U);

    // Unconditional block.
    const auto b_wifi = evaluate_app_firewall(rules, 10100, NetTransport::Wifi);
    ASSERT_TRUE(b_wifi.has_value());
    EXPECT_EQ(b_wifi->dir, Direction::Block);
    EXPECT_EQ(b_wifi->rule, "app_firewall_block");

    // Wi-Fi allowed, cellular blocked.
    EXPECT_FALSE(evaluate_app_firewall(rules, 10101, NetTransport::Wifi).has_value());
    const auto c_blk = evaluate_app_firewall(rules, 10101, NetTransport::Cellular);
    ASSERT_TRUE(c_blk.has_value());
    EXPECT_EQ(c_blk->dir, Direction::Block);
    EXPECT_EQ(c_blk->rule, "app_firewall_cellular_block");

    // Wi-Fi blocked, cellular direct.
    const auto w_blk = evaluate_app_firewall(rules, 10102, NetTransport::Wifi);
    ASSERT_TRUE(w_blk.has_value());
    EXPECT_EQ(w_blk->dir, Direction::Block);
    EXPECT_EQ(w_blk->rule, "app_firewall_wifi_block");
    const auto c_dir = evaluate_app_firewall(rules, 10102, NetTransport::Cellular);
    ASSERT_TRUE(c_dir.has_value());
    EXPECT_EQ(c_dir->dir, Direction::Direct);

    // VPN action allowed on both.
    const auto v_wifi = evaluate_app_firewall(rules, 10103, NetTransport::Wifi);
    ASSERT_TRUE(v_wifi.has_value());
    EXPECT_EQ(v_wifi->dir, Direction::Vpn);

    // Unknown UID or negative UID falls through.
    EXPECT_FALSE(evaluate_app_firewall(rules, 99999, NetTransport::Wifi).has_value());
    EXPECT_FALSE(evaluate_app_firewall(rules, -1, NetTransport::Cellular).has_value());

    // Strict JSON parser rejects malformed fields and handles nested objects / braces in strings.
    EXPECT_TRUE(parse_app_firewall_json("[{\"uid\":10100,\"action\":null,\"other\":\"block\"}]").empty());
    EXPECT_TRUE(parse_app_firewall_json("[{\"uid\":10100,\"wifi\":trueish}]").empty());
    EXPECT_TRUE(parse_app_firewall_json("[{\"uid\":123abc,\"action\":\"block\"}]").empty());
    EXPECT_TRUE(parse_app_firewall_json("[{\"uid\":10100,\"action\":\"block\"}] trailing").empty());
    const auto nested = parse_app_firewall_json(
        "[{\"meta\":{\"note\":\"brace } ok\"},\"uid\":10200,\"action\":\"block\",\"wifi\":false,\"cellular\":true}]");
    ASSERT_EQ(nested.size(), 1U);
    EXPECT_EQ(nested[0].uid, 10200);
    EXPECT_EQ(nested[0].action, FirewallAction::Block);
    EXPECT_FALSE(nested[0].allow_wifi);
}

}  // namespace
