#include <gtest/gtest.h>
#include "policy/config.hpp"

namespace {
using namespace awgcore::policy;

TEST(PolicyConfTest, ParsesDefaultsAndAndroidKeys) {
    const auto r = parse_policy_conf(
        "# comment\n"
        "[policy]\n"
        "default_mode = direct\n"
        "kill_switch = true\n"
        "auto_home_horizon = yes\n"
        "ru_bypass_enabled = 1\n"
        "ru_tld_bypass = on\n"
        "mss_clamp = 1200\n"
        "mtu = 1280\n"
        "tether_mode = dns\n"
        "unbound_user = _unbound\n"
        "root_dot_upstreams = 1.1.1.1@853#cloudflare-dns.com, 9.9.9.9#dns.quad9.net\n");
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(r.config.default_mode, "direct");
    EXPECT_TRUE(r.config.kill_switch);
    EXPECT_TRUE(r.config.auto_home_horizon);
    EXPECT_TRUE(r.config.ru_bypass_enabled);
    EXPECT_TRUE(r.config.ru_tld_bypass);
    EXPECT_EQ(r.config.mss_clamp, 1200);
    EXPECT_EQ(r.config.mtu, 1280);
    EXPECT_EQ(r.config.tether_mode, "dns");
    EXPECT_EQ(r.config.unbound_user, "_unbound");
    ASSERT_EQ(r.config.root_dot_upstreams.size(), 2U);
    EXPECT_EQ(r.config.root_dot_upstreams[0].to_unbound_addr(), "1.1.1.1@853#cloudflare-dns.com");
    EXPECT_EQ(r.config.root_dot_upstreams[1].to_unbound_addr(), "9.9.9.9@853#dns.quad9.net");
}

TEST(PolicyConfTest, EmptyUsesSafeDefaults) {
    const auto r = parse_policy_conf("");
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(r.config.default_mode, "vpn");
    EXPECT_FALSE(r.config.kill_switch);
    EXPECT_EQ(r.config.mss_clamp, 1240);
    EXPECT_EQ(r.config.root_dot_upstreams.size(), 4U);
}

TEST(PolicyConfTest, RejectsInvalidValuesAndUpstreams) {
    EXPECT_FALSE(parse_policy_conf("default_mode = bogus\n").ok);
    EXPECT_FALSE(parse_policy_conf("mss_clamp = 400\n").ok);
    EXPECT_FALSE(parse_policy_conf("ru_feed_url = https://evil.example/ru.zone\n").ok);
    EXPECT_FALSE(parse_policy_conf("ru_feed_url = http://www.ipdeny.com/ru.zone\n").ok);
    EXPECT_FALSE(parse_policy_conf("unbound_user = ../root\n").ok);
    EXPECT_FALSE(parse_upstream_spec("127.0.0.1@853").has_value());
    EXPECT_FALSE(parse_upstream_spec("169.254.1.1@853").has_value());
    EXPECT_FALSE(parse_upstream_spec("1.1.1.1@70000").has_value());
    EXPECT_TRUE(validate_unbound_user("1000").has_value());
    EXPECT_FALSE(validate_unbound_user("4294967295").has_value());
}
}  // namespace
