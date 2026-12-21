#include "awg/watchdog.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <array>
#include <cstdint>
#include <string_view>
#include <gtest/gtest.h>
#include "fakes.hpp"

namespace {

TEST(WatchdogTest, DozeBootTimeJumpResetsStallCounters) {
    awgcore::fakes::FakeClock clk;
    awgcore::awg::WatchdogCounters st;

    EXPECT_EQ(awgcore::awg::evaluate_watchdog_tick(st, 100, 100, false, clk, 2),
              awgcore::awg::WatchdogDecision::Continue);
    clk.mono += 1000;
    clk.boot += 1000;
    EXPECT_EQ(awgcore::awg::evaluate_watchdog_tick(st, 200, 100, false, clk, 2),
              awgcore::awg::WatchdogDecision::Continue);
    EXPECT_EQ(st.unanswered_tx_ticks, 1U);

    // Simulate 6s Doze suspend gap (boot advances 7s, mono advances 1s).
    clk.mono += 1000;
    clk.boot += 7000;
    EXPECT_EQ(awgcore::awg::evaluate_watchdog_tick(st, 300, 100, false, clk, 2),
              awgcore::awg::WatchdogDecision::Continue);
    EXPECT_EQ(st.unanswered_tx_ticks, 0U);

    // Two unanswered TX ticks without Doze jump fail stale; idle tick does not increment.
    clk.mono += 1000;
    clk.boot += 1000;
    EXPECT_EQ(awgcore::awg::evaluate_watchdog_tick(st, 300, 100, false, clk, 2),
              awgcore::awg::WatchdogDecision::Continue);
    EXPECT_EQ(st.unanswered_tx_ticks, 0U);
    clk.mono += 1000;
    clk.boot += 1000;
    EXPECT_EQ(awgcore::awg::evaluate_watchdog_tick(st, 400, 100, false, clk, 2),
              awgcore::awg::WatchdogDecision::Continue);
    clk.mono += 1000;
    clk.boot += 1000;
    EXPECT_EQ(awgcore::awg::evaluate_watchdog_tick(st, 500, 100, false, clk, 2),
              awgcore::awg::WatchdogDecision::FailStale);
    clk.mono += 1000;
    clk.boot += 1000;
    EXPECT_EQ(awgcore::awg::evaluate_watchdog_tick(st, 500, 200, true, clk, 2),
              awgcore::awg::WatchdogDecision::Continue);
    EXPECT_EQ(st.unanswered_tx_ticks, 0U);
}

TEST(WatchdogTest, HandshakeOutcomesAndAllPathStatesAndLiveTcpProbe) {
    using awgcore::ports::HandshakeOutcome;
    EXPECT_EQ(awgcore::awg::classify_handshake_outcome({10, 10, 100, 1}, 16000), HandshakeOutcome::InitialOk);
    EXPECT_EQ(awgcore::awg::classify_handshake_outcome({0, 0, 0, 0}, 5000), HandshakeOutcome::TimedOut);
    EXPECT_EQ(awgcore::awg::classify_handshake_outcome({0, 0, 0, 0}, 15000), HandshakeOutcome::RouteTxZero);
    EXPECT_EQ(awgcore::awg::classify_handshake_outcome({100, 0, 0, 1}, 15000), HandshakeOutcome::PeerDropRxZero);
    EXPECT_EQ(awgcore::awg::classify_handshake_outcome({100, 100, 0, 2}, 15000), HandshakeOutcome::KeyOrObfuscationMismatch);
    EXPECT_EQ(awgcore::awg::classify_handshake_outcome({100, 100, 0, 0}, 15000), HandshakeOutcome::TimedOut);

    awgcore::awg::ZeroKeepaliveKickState nz{25, false, false};
    EXPECT_EQ(awgcore::awg::evaluate_zero_keepalive_kick(nz, false), std::nullopt);
    EXPECT_EQ(awgcore::awg::classify_vpn_path({true, false, false, false}).state, awgcore::ports::VpnPathState::Bypassed);
    EXPECT_EQ(awgcore::awg::classify_vpn_path({true, false, false, true}).state, awgcore::ports::VpnPathState::RolledBack);
    EXPECT_EQ(awgcore::awg::classify_vpn_path({false, false, false, false}).state, awgcore::ports::VpnPathState::Down);

    const int srv = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(srv, 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    ASSERT_EQ(::bind(srv, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)), 0);
    ASSERT_EQ(::listen(srv, 2), 0);
    socklen_t slen = sizeof(sin);
    ASSERT_EQ(::getsockname(srv, reinterpret_cast<sockaddr*>(&sin), &slen), 0);
    const std::uint16_t open_port = ntohs(sin.sin_port);

    awgcore::fakes::FakeProtectFd pf;
    const std::array<std::string_view, 1> ru{"127.0.0.1"};
    const std::array<std::string_view, 1> gl{"invalid-ip"};
    const auto live = awgcore::awg::probe_ru_allowlist_targets(pf, 11ULL, ru, gl, open_port, 500);
    EXPECT_TRUE(live.ru_reachable);
    EXPECT_FALSE(live.global_reachable);
    EXPECT_TRUE(live.carrier_ru_allowlist);
    pf.allow = false;
    const auto denied = awgcore::awg::probe_ru_allowlist_targets(pf, 11ULL, ru, gl, open_port, 500);
    EXPECT_FALSE(denied.ru_reachable);
    ::close(srv);
}

TEST(WatchdogTest, ZeroKeepaliveKickAndPathClassifierAndRuAllowlist) {
    awgcore::awg::ZeroKeepaliveKickState ka{0, false, false};
    EXPECT_EQ(awgcore::awg::evaluate_zero_keepalive_kick(ka, false), std::optional<std::uint32_t>{1U});
    EXPECT_EQ(awgcore::awg::evaluate_zero_keepalive_kick(ka, false), std::nullopt);
    EXPECT_EQ(awgcore::awg::evaluate_zero_keepalive_kick(ka, true), std::optional<std::uint32_t>{0U});
    EXPECT_EQ(awgcore::awg::evaluate_zero_keepalive_kick(ka, true), std::nullopt);

    const auto p1 = awgcore::awg::classify_vpn_path({true, true, false, false});
    EXPECT_EQ(p1.state, awgcore::ports::VpnPathState::InPath);
    EXPECT_EQ(p1.in_tunnel, std::optional<bool>{true});

    const auto p2 = awgcore::awg::classify_vpn_path({true, false, true, false});
    EXPECT_EQ(p2.state, awgcore::ports::VpnPathState::DisabledByOperator);
    EXPECT_EQ(p2.expected, std::optional<bool>{true});

    const auto p3 = awgcore::awg::classify_vpn_path({std::nullopt, false, false, false});
    EXPECT_EQ(p3.state, awgcore::ports::VpnPathState::Unknown);
    EXPECT_TRUE(p3.missing_iface);

    const std::array<std::string_view, 1> ru{"77.88.8.8"};
    const std::array<std::string_view, 3> gl{"1.1.1.1", "8.8.8.8", "9.9.9.9"};
    auto probe_ru_only = [](void*, std::string_view ip, std::uint16_t, std::uint32_t) noexcept -> bool {
        return ip == "77.88.8.8";
    };
    const auto res = awgcore::awg::evaluate_ru_allowlist_probe(ru, gl, probe_ru_only, nullptr);
    EXPECT_TRUE(res.ru_reachable);
    EXPECT_FALSE(res.global_reachable);
    EXPECT_TRUE(res.carrier_ru_allowlist);

    EXPECT_EQ(awgcore::awg::stale_handshake_threshold_ms(180), 210000);
    EXPECT_TRUE(awgcore::awg::is_within_settle_grace(20000, 1000));
    EXPECT_FALSE(awgcore::awg::is_within_settle_grace(50000, 1000));
}

}  // namespace
