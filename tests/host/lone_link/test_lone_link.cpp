#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include "fakes.hpp"

#if defined(AWG_LONE_MOD_jni)
#include "jni/jni.hpp"
TEST(LoneLinkJni, ProtectsSocket) {
    awgcore::fakes::FakeProtectFd pf;
    awgcore::jni::JniFacade jni(pf);
    EXPECT_EQ(jni.abi_version(), 1);
    EXPECT_TRUE(jni.protect_socket(7, 42ULL));
    EXPECT_FALSE(jni.protect_socket(-1, 42ULL));
    EXPECT_EQ(pf.calls.size(), 1U);
}
#elif defined(AWG_LONE_MOD_net)
#include "net/net.hpp"
TEST(LoneLinkNet, BindsUplink) {
    awgcore::fakes::FakeProtectFd pf;
    awgcore::net::SocketGuard sg(pf);
    EXPECT_TRUE(sg.bind_uplink(5, 99ULL));
    EXPECT_FALSE(sg.bind_uplink(5, 0ULL));
}
#elif defined(AWG_LONE_MOD_awg)
#include "awg/awg.hpp"
TEST(LoneLinkAwg, StartsSessionWithPorts) {
    awgcore::fakes::FakeProtectFd pf;
    awgcore::fakes::FakeClock clk;
    awgcore::fakes::FakeRng rng;
    awgcore::fakes::FakeSink sink;
    awgcore::awg::TunnelSession s(pf, clk, rng, sink);
    EXPECT_TRUE(s.start(9, 100ULL));
    EXPECT_EQ(s.started_at_ms(), 1000);
    EXPECT_NE(s.session_nonce(), 0ULL);
    EXPECT_EQ(sink.frames.size(), 1U);
}
#elif defined(AWG_LONE_MOD_resolver)
#include "resolver/resolver.hpp"
TEST(LoneLinkResolver, ResolvesWire) {
    awgcore::fakes::FakeResolver res;
    awgcore::fakes::FakeClock clk;
    awgcore::resolver::DnsFront front(res, clk);
    std::array<std::uint8_t, 12> q{};
    std::array<std::uint8_t, 32> r{};
    EXPECT_EQ(front.handle_query(q, r), 12U);
    EXPECT_EQ(front.last_query_ms(), 1000);
}
#elif defined(AWG_LONE_MOD_filter)
#include "filter/filter.hpp"
TEST(LoneLinkFilter, LoadsFeed) {
    awgcore::fakes::FakeFeedSource src;
    awgcore::filter::FilterEngine eng(src);
    std::array<std::uint8_t, 64> buf{};
    EXPECT_GT(eng.load_ruleset("ru", buf), 0U);
    EXPECT_TRUE(eng.is_loaded());
}
#elif defined(AWG_LONE_MOD_netstack)
#include "netstack/netstack.hpp"
TEST(LoneLinkNetstack, RoutesByDecision) {
    awgcore::fakes::FakeDecider dec;
    awgcore::fakes::FakeSink vpn, direct;
    awgcore::netstack::FlowRouter rt(dec, vpn, direct);
    std::array<std::uint8_t, 4> pkt{1, 2, 3, 4};
    EXPECT_EQ(rt.route_packet({0x01010101U, 443}, pkt), awgcore::ports::Direction::Vpn);
    EXPECT_EQ(vpn.packets.size(), 1U);
    EXPECT_EQ(direct.packets.size(), 0U);
}
#elif defined(AWG_LONE_MOD_policy)
#include "policy/policy.hpp"
TEST(LoneLinkPolicy, DecidesLoopbackAndVpn) {
    awgcore::policy::PolicyEngine pe(true, false);
    EXPECT_EQ(pe.decide({0x7F000001U, 53}).dir, awgcore::ports::Direction::Local);
    EXPECT_EQ(pe.decide({0x01010101U, 443}).dir, awgcore::ports::Direction::Vpn);
}
#elif defined(AWG_LONE_MOD_horizon)
#include "horizon/horizon.hpp"
TEST(LoneLinkHorizon, ProbesTrustedHorizon) {
    awgcore::fakes::FakeProtectFd pf;
    awgcore::fakes::FakeClock clk;
    awgcore::horizon::HorizonMonitor hm(pf, clk);
    EXPECT_TRUE(hm.probe(4, 77ULL, true));
    EXPECT_TRUE(hm.is_trusted());
    EXPECT_EQ(hm.last_probe_ms(), 1000);
}
#elif defined(AWG_LONE_MOD_feed)
#include "feed/feed.hpp"
TEST(LoneLinkFeed, RefreshesFeed) {
    awgcore::fakes::FakeFeedSource src;
    awgcore::feed::FeedLoader fl(src);
    std::array<std::uint8_t, 64> buf{};
    EXPECT_GT(fl.refresh("ru-base", buf), 0U);
}
#elif defined(AWG_LONE_MOD_consistency)
#include "consistency/consistency.hpp"
TEST(LoneLinkConsistency, VerifiesCountry) {
    awgcore::fakes::FakeGeoSource geo;
    awgcore::consistency::ConsistencyChecker cc(geo);
    awgcore::ports::GeoPoint pt{};
    EXPECT_TRUE(cc.verify_country("NL", "NL", pt));
    EXPECT_FALSE(cc.verify_country("NL", "DE", pt));
}
#elif defined(AWG_LONE_MOD_bootstrap)
#include "bootstrap/bootstrap.hpp"
TEST(LoneLinkBootstrap, ResolvesEndpoint) {
    awgcore::fakes::FakeProtectFd pf;
    awgcore::fakes::FakeResolver res;
    awgcore::bootstrap::EndpointBootstrap bs(pf, res);
    std::array<std::uint8_t, 12> q{};
    std::array<std::uint8_t, 32> r{};
    EXPECT_EQ(bs.resolve_endpoint(6, 55ULL, q, r), 12U);
}
#elif defined(AWG_LONE_MOD_gateway)
#include "gateway/gateway.hpp"
TEST(LoneLinkGateway, SendsProtectedRequest) {
    awgcore::fakes::FakeProtectFd pf;
    awgcore::fakes::FakeRng rng;
    awgcore::fakes::FakeSink sink;
    awgcore::gateway::GatewayClient gw(pf, rng, sink);
    std::array<std::uint8_t, 8> body{1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_TRUE(gw.send_request(8, 33ULL, body));
    EXPECT_NE(gw.last_req_id(), 0ULL);
    EXPECT_EQ(sink.frames.size(), 1U);
}
#elif defined(AWG_LONE_MOD_service)
#include "service/service.hpp"
TEST(LoneLinkService, TransitionsState) {
    awgcore::fakes::FakeSink sink;
    awgcore::fakes::FakeClock clk;
    awgcore::fakes::FakeDecider dec;
    awgcore::service::ServiceStateMachine sm(sink, clk, dec);
    EXPECT_TRUE(sm.activate({0x01010101U, 443}));
    sm.deactivate();
    EXPECT_EQ(sink.statuses.size(), 2U);
    EXPECT_EQ(sm.last_transition_ms(), 1000);
}
#elif defined(AWG_LONE_MOD_ctrl)
#include "ctrl/ctrl.hpp"
TEST(LoneLinkCtrl, DispatchesStatus) {
    awgcore::fakes::FakeSink sink;
    awgcore::ctrl::CtrlDispatcher cd(sink);
    awgcore::ports::StatusSnapshot snap{};
    EXPECT_TRUE(cd.dispatch_status("status", snap));
    EXPECT_FALSE(cd.dispatch_status("unknown", snap));
    EXPECT_EQ(sink.statuses.size(), 1U);
}
#else
#error "AWG_LONE_MOD_<mod> must be defined"
#endif
