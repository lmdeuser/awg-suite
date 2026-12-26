#include <gtest/gtest.h>
#include <rapidcheck/gtest.h>
#include <cstdint>
#include <string>
#include "fakes.hpp"
#include "horizon/probe.hpp"

namespace {
using namespace awgcore::horizon;

TEST(HorizonConfTest, NormalizesHexAndBase64SpkiPins) {
    const std::string hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const auto n1 = normalize_spki_pin("01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF");
    ASSERT_TRUE(n1.has_value());
    EXPECT_EQ(*n1, hex);

    const auto n2 = normalize_spki_pin("sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    ASSERT_TRUE(n2.has_value());
    EXPECT_EQ(*n2, std::string(64, '0'));

    EXPECT_FALSE(normalize_spki_pin("not-a-pin").has_value());
    EXPECT_FALSE(normalize_spki_pin("sha256//AAAA").has_value());
}

TEST(HorizonConfTest, ParsesArbitrarySubnetsAndDynamicAutoGateway) {
    const auto r = parse_horizon_conf(
        "# Explicit arbitrary subnets + multi-pin\n"
        "subnet = 198.51.100.0/24, 203.0.113.0/24, 2001:db8:1::/64\n"
        "gateway = 198.51.100.1\n"
        "tls_host = 198.51.100.1\n"
        "tls_port = 8443\n"
        "tls_server_name = router.home.arpa\n"
        "spki_sha256 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef, sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "local_zone = lan\n"
        "local_dns = 198.51.100.1, 203.0.113.53@853#dns.home.arpa\n"
        "standby_vpn = true\n",
        "home-a");
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(r.profile.name, "home-a");
    ASSERT_EQ(r.profile.subnets.size(), 3U);
    EXPECT_EQ(r.profile.gateway, "198.51.100.1");
    EXPECT_EQ(r.profile.tls_port, 8443);
    ASSERT_EQ(r.profile.spki_sha256.size(), 2U);
    EXPECT_EQ(r.profile.local_zone, "lan");
    ASSERT_EQ(r.profile.local_dns_servers.size(), 2U);
    EXPECT_TRUE(r.profile.standby_vpn);

    // Dynamic subnet-agnostic profile: gateway/tls_host resolved from active uplink, SPKI pin still required.
    const auto dyn = parse_horizon_conf(
        "gateway = auto\n"
        "tls_host = auto\n"
        "spki_sha256 = sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "local_zone = lan\n",
        "auto-home");
    ASSERT_TRUE(dyn.ok) << dyn.error;
    EXPECT_TRUE(dyn.profile.subnets.empty());
    EXPECT_TRUE(dyn.profile.gateway.empty());
    EXPECT_TRUE(dyn.profile.tls_host.empty());

    // Missing spki_sha256 MUST fail closed even with dynamic gateway.
    EXPECT_FALSE(parse_horizon_conf("gateway = auto\ntls_host = auto\n").ok);

    // Unknown keys and invalid booleans MUST fail closed (prevent silent subnet/guard bypass).
    EXPECT_FALSE(parse_horizon_conf(
        "allowed_subnets = 198.51.100.0/24\n"
        "spki_sha256 = sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").ok);
    EXPECT_FALSE(parse_horizon_conf(
        "standby_vpn = maybe\n"
        "spki_sha256 = sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").ok);
}

TEST(HorizonConfTest, HomeDotRecheckEnforces60sInterval) {
    awgcore::fakes::FakeClock clk;
    clk.mono = 10000;
    HomeDotRecheck recheck(clk);
    HorizonEvaluation ev;
    ev.trusted = true;
    ev.root_fallback_gateway = "198.51.100.1";

    int probes = 0;
    bool dot_up = false;
    EXPECT_TRUE(recheck.update(ev, false, [&] { ++probes; return dot_up; }));
    EXPECT_TRUE(recheck.fallback_active());
    EXPECT_EQ(recheck.fallback_gateway(), "198.51.100.1");
    EXPECT_EQ(probes, 1);

    clk.mono = 40000;
    EXPECT_TRUE(recheck.update(ev, false, [&] { ++probes; return dot_up; }));
    EXPECT_EQ(probes, 1);

    clk.mono = 70000;
    dot_up = true;
    EXPECT_FALSE(recheck.update(ev, false, [&] { ++probes; return dot_up; }));
    EXPECT_EQ(probes, 2);
    EXPECT_FALSE(recheck.fallback_active());
}

RC_GTEST_PROP(HorizonConfProp, ParsesArbitraryGeneratedSubnetsAndGateways, ()) {
    const auto a = *rc::gen::inRange<std::uint32_t>(1, 223);
    RC_PRE(a != 127);
    const auto b = *rc::gen::inRange<std::uint32_t>(0, 255);
    const auto c = *rc::gen::inRange<std::uint32_t>(0, 255);
    const auto pfx = *rc::gen::inRange<std::uint32_t>(16, 28);
    const std::string gw = std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c) + ".1";
    const std::string conf =
        "subnet = " + gw + "/" + std::to_string(pfx) + "\n"
        "gateway = " + gw + "\n"
        "tls_host = " + gw + "\n"
        "spki_sha256 = sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "local_zone = lan\n"
        "local_dns = " + gw + "\n";
    const auto parsed = parse_horizon_conf(conf, "gen-net");
    RC_ASSERT(parsed.ok);
    RC_ASSERT(parsed.profile.gateway == gw);
    RC_ASSERT(parsed.profile.tls_host == gw);
    RC_ASSERT(parsed.profile.subnets.size() == 1U);
}
}  // namespace
