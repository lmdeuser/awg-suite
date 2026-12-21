#include <array>
#include <cstdint>
#include <string_view>
#include <gtest/gtest.h>
#include "net/ipv6.hpp"

namespace {
using namespace awgcore::net;

constexpr std::array<std::uint8_t, 16> kLoopback{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr std::array<std::uint8_t, 16> kGoogleDns{0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88};
constexpr std::array<std::uint8_t, 16> kLinkLocal{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr std::array<std::uint8_t, 16> kUla{0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr std::array<std::uint8_t, 16> kUnspec{};

TEST(Ipv6Guard, LoopbackOwnSocketAndTunnelSuppression) {
    EXPECT_TRUE(is_loopback_ipv6(kLoopback));
    EXPECT_FALSE(is_loopback_ipv6(kUnspec));
    EXPECT_FALSE(is_loopback_ipv6(kGoogleDns));

    const Ipv6GuardConfig dis{true, true, false};
    EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Tcp, kLoopback, 53, false}, dis), Ipv6GuardAction::Allow);
    EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Udp, kLoopback, 443, false}, dis), Ipv6GuardAction::Allow);
    EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Tcp, kGoogleDns, 443, true}, dis), Ipv6GuardAction::Allow);

    for (const auto& addr : {kGoogleDns, kLinkLocal, kUla}) {
        EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Tcp, addr, 443, false}, dis), Ipv6GuardAction::RejectTcpRst);
        EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Udp, addr, 53, false}, dis), Ipv6GuardAction::RejectIcmpv6NoRoute);
        EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Other, addr, 0, false}, dis), Ipv6GuardAction::RejectIcmpv6NoRoute);
    }

    const Ipv6GuardConfig tun_no_v6{false, true, false};
    EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Tcp, kGoogleDns, 443, false}, tun_no_v6), Ipv6GuardAction::RejectTcpRst);
    EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Udp, kUla, 53, false}, tun_no_v6), Ipv6GuardAction::RejectIcmpv6NoRoute);

    const Ipv6GuardConfig allow_tun_v6{false, true, true};
    const Ipv6GuardConfig allow_idle{false, false, false};
    EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Tcp, kGoogleDns, 443, false}, allow_tun_v6), Ipv6GuardAction::Allow);
    EXPECT_EQ(evaluate_ipv6_guard({Ipv6GuardProto::Udp, kGoogleDns, 53, false}, allow_idle), Ipv6GuardAction::Allow);
}

TEST(Ipv6Guard, ValidatesTunBuilderHasNoGlobalV6) {
    const std::array<std::string_view, 1> v4_addrs{"10.255.0.2/32"};
    const std::array<std::string_view, 1> v4_routes{"0.0.0.0/0"};
    const std::array<std::string_view, 2> v6_addrs{"10.255.0.2/32", "fd00::1/64"};
    const std::array<std::string_view, 2> v6_routes{"0.0.0.0/0", "2001:db8::/32"};
    const std::array<std::string_view, 2> v6_default{"0.0.0.0/0", "::/0"};
    const std::array<std::string_view, 1> lo_v6{"::1/128"};
    const std::array<std::string_view, 1> bad_pfx{"2001:db8::1/129"};
    const std::array<std::string_view, 1> bad_tok{"not-an-ip"};
    const std::array<std::string_view, 1> bad_v4{"10.0.0.1/33"};
    const std::array<std::string_view, 1> bad_empty{""};

    const Ipv6GuardConfig dis{true, true, false};
    const Ipv6GuardConfig no_v6{false, true, false};
    const Ipv6GuardConfig has_v6{false, true, true};

    EXPECT_TRUE(validate_tun_builder_no_global_v6(v4_addrs, v4_routes, dis));
    EXPECT_TRUE(validate_tun_builder_no_global_v6(lo_v6, v4_routes, dis));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(v6_addrs, v4_routes, dis));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(v4_addrs, v6_routes, dis));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(v4_addrs, v6_default, dis));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(v6_addrs, v4_routes, no_v6));
    EXPECT_TRUE(validate_tun_builder_no_global_v6(v6_addrs, v6_routes, has_v6));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(bad_pfx, v4_routes, has_v6));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(bad_tok, v4_routes, dis));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(bad_v4, v4_routes, dis));
    EXPECT_FALSE(validate_tun_builder_no_global_v6(bad_empty, v4_routes, dis));
}
}  // namespace
