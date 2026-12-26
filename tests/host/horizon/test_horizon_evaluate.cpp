#include <gtest/gtest.h>
#include <rapidcheck/gtest.h>
#include <algorithm>
#include <string>
#include <vector>
#include "fakes.hpp"
#include "horizon/horizon.hpp"
#include "horizon/probe.hpp"

namespace {
using namespace awgcore::horizon;

bool contains_str(const std::vector<std::string>& v, std::string_view needle) {
    return std::find(v.begin(), v.end(), needle) != v.end();
}

TEST(HorizonEvaluateTest, MultiPinRotationAndAutoHomeStandbyDecoupling) {
    const std::string pin_a(64, 'a');
    const std::string pin_b(64, 'b');
    const std::string pin_bad(64, 'f');

    HorizonProfile prof;
    prof.name = "home-net";
    prof.subnets = {"198.51.100.0/24"};
    prof.gateway = "198.51.100.1";
    prof.tls_host = "198.51.100.1";
    prof.tls_port = 8443;
    prof.spki_sha256 = {pin_a, pin_b};
    prof.local_zone = "lan";
    prof.local_dns_servers = {"198.51.100.1"};
    prof.standby_vpn = true;

    UplinkSnapshot primary;
    primary.interface = "wlan0";
    primary.local_ips = {"198.51.100.42/24"};
    primary.gateway_v4 = "198.51.100.1";
    primary.is_primary_default = true;

    // Secondary pin succeeds + auto_home_horizon=true -> trusted AND standby.
    const auto ev_standby = evaluate_horizons(
        std::span<const HorizonProfile>(&prof, 1),
        std::span<const UplinkSnapshot>(&primary, 1),
        /*auto_home_horizon=*/true,
        [&](std::string_view host, std::uint16_t port, std::string_view, int) -> SpkiProbeResult {
            EXPECT_EQ(host, "198.51.100.1");
            EXPECT_EQ(port, 8443U);
            return {true, pin_b, {}};
        });
    EXPECT_TRUE(ev_standby.trusted);
    EXPECT_TRUE(ev_standby.standby_home_gateway);
    EXPECT_EQ(ev_standby.matched_horizon, "home-net");
    EXPECT_EQ(ev_standby.root_fallback_gateway, "198.51.100.1");
    EXPECT_FALSE(contains_str(ev_standby.sealed_zones, "lan"));

    // auto_home_horizon=false decouples standby while keeping trusted local zone.
    const auto ev_decoupled = evaluate_horizons(
        std::span<const HorizonProfile>(&prof, 1),
        std::span<const UplinkSnapshot>(&primary, 1),
        /*auto_home_horizon=*/false,
        [&](std::string_view, std::uint16_t, std::string_view, int) -> SpkiProbeResult {
            return {true, pin_a, {}};
        });
    EXPECT_TRUE(ev_decoupled.trusted);
    EXPECT_FALSE(ev_decoupled.standby_home_gateway);
    EXPECT_FALSE(contains_str(ev_decoupled.sealed_zones, "lan"));

    // Non-primary secondary uplink -> trusted=true, standby=false.
    UplinkSnapshot secondary = primary;
    secondary.is_primary_default = false;
    const auto ev_secondary = evaluate_horizons(
        std::span<const HorizonProfile>(&prof, 1),
        std::span<const UplinkSnapshot>(&secondary, 1),
        /*auto_home_horizon=*/true,
        [&](std::string_view, std::uint16_t, std::string_view, int) -> SpkiProbeResult {
            return {true, pin_a, {}};
        });
    EXPECT_TRUE(ev_secondary.trusted);
    EXPECT_FALSE(ev_secondary.standby_home_gateway);
    EXPECT_TRUE(ev_secondary.root_fallback_gateway.empty());

    // Wrong SPKI pin -> fail closed AND seal lan zone.
    const auto ev_bad = evaluate_horizons(
        std::span<const HorizonProfile>(&prof, 1),
        std::span<const UplinkSnapshot>(&primary, 1),
        /*auto_home_horizon=*/true,
        [&](std::string_view, std::uint16_t, std::string_view, int) -> SpkiProbeResult {
            return {true, pin_bad, {}};
        });
    EXPECT_FALSE(ev_bad.trusted);
    EXPECT_FALSE(ev_bad.standby_home_gateway);
    EXPECT_TRUE(contains_str(ev_bad.sealed_zones, "lan"));
}

TEST(HorizonEvaluateTest, DynamicAutoGatewayResolvesFromActiveUplinkAndUntrustedSealsLan) {
    const std::string pin(64, 'c');
    HorizonProfile auto_prof;
    auto_prof.name = "dynamic-home";
    auto_prof.tls_port = 443;
    auto_prof.spki_sha256 = {pin};
    auto_prof.local_zone = "lan";
    auto_prof.standby_vpn = true;

    UplinkSnapshot uplink;
    uplink.interface = "wlan0";
    uplink.local_ips = {"203.0.113.77/24"};
    uplink.gateway_v4 = "203.0.113.1";
    uplink.is_primary_default = true;

    std::string probed_host;
    const auto ev = evaluate_horizons(
        std::span<const HorizonProfile>(&auto_prof, 1),
        std::span<const UplinkSnapshot>(&uplink, 1),
        true,
        [&](std::string_view host, std::uint16_t, std::string_view, int) -> SpkiProbeResult {
            probed_host = std::string(host);
            return {true, pin, {}};
        });
    EXPECT_TRUE(ev.trusted);
    EXPECT_TRUE(ev.standby_home_gateway);
    EXPECT_EQ(probed_host, "203.0.113.1");

    // Empty profiles -> untrusted and lan zone is sealed.
    const auto empty_ev = evaluate_horizons(
        std::span<const HorizonProfile>{},
        std::span<const UplinkSnapshot>(&uplink, 1),
        true,
        nullptr);
    EXPECT_FALSE(empty_ev.trusted);
    EXPECT_TRUE(contains_str(empty_ev.sealed_zones, "lan"));
}

RC_GTEST_PROP(HorizonEvaluateProp, MatchesAnyGeneratedSubnetAndGateway, ()) {
    const auto a = *rc::gen::inRange<std::uint32_t>(1, 223);
    RC_PRE(a != 127);
    const auto b = *rc::gen::inRange<std::uint32_t>(0, 255);
    const auto c = *rc::gen::inRange<std::uint32_t>(0, 255);
    const auto host_oct = *rc::gen::inRange<std::uint32_t>(2, 254);

    const std::string net = std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c) + ".0/24";
    const std::string gw = std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c) + ".1";
    const std::string ip = std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c) + "." + std::to_string(host_oct);
    const std::string pin(64, '5');

    HorizonProfile prof;
    prof.name = "gen";
    prof.subnets = {net};
    prof.gateway = gw;
    prof.tls_host = gw;
    prof.spki_sha256 = {pin};
    prof.local_zone = "home.arpa";
    prof.local_dns_servers = {gw};
    prof.standby_vpn = true;

    UplinkSnapshot up;
    up.interface = "wlan0";
    up.local_ips = {ip + "/24"};
    up.gateway_v4 = gw;
    up.is_primary_default = true;

    const auto ev = evaluate_horizons(
        std::span<const HorizonProfile>(&prof, 1),
        std::span<const UplinkSnapshot>(&up, 1),
        true,
        [&](std::string_view host, std::uint16_t, std::string_view, int) -> SpkiProbeResult {
            return {host == gw, pin, {}};
        });
    RC_ASSERT(ev.trusted);
    RC_ASSERT(ev.standby_home_gateway);
    RC_ASSERT(ev.root_fallback_gateway == gw);
}

}  // namespace
