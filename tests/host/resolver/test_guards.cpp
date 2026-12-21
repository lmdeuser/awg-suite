#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <unistd.h>
#include <vector>
#include <event2/event.h>
#include <gtest/gtest.h>
#include "dot_stub/dot_stub.hpp"
#include "resolver/doh_list.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/guards.hpp"
#include "resolver/resolver.hpp"
#include "resolver/unbound_ctx.hpp"

namespace {
namespace fs = std::filesystem;
using namespace awgcore::resolver;
using namespace awgcore::test_support;

constexpr std::uint32_t ip4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) noexcept {
    return (std::uint32_t{a} << 24) | (std::uint32_t{b} << 16) | (std::uint32_t{c} << 8) | d;
}
std::vector<std::uint8_t> make_query(std::uint16_t id, std::string_view qname, std::uint16_t qtype) {
    std::vector<std::uint8_t> q{std::uint8_t(id >> 8), std::uint8_t(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    for (std::size_t pos = 0; pos < qname.size();) {
        auto dot = qname.find('.', pos);
        if (dot == std::string_view::npos) dot = qname.size();
        if (dot > pos) { q.push_back(std::uint8_t(dot - pos)); q.insert(q.end(), qname.begin() + pos, qname.begin() + dot); }
        pos = dot + 1;
    }
    q.insert(q.end(), {0, std::uint8_t(qtype >> 8), std::uint8_t(qtype), 0, 1});
    return q;
}
bool wait_until(EventLoop& loop, const bool& done, int ms = 4000) {
    if (done) return true;
    bool to = false;
    event* tm = event_new(static_cast<event_base*>(loop.native_handle()), -1, 0,
                          [](evutil_socket_t, short, void* a) { *static_cast<bool*>(a) = true; }, &to);
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    event_add(tm, &tv);
    while (!done && !to) loop.run_once();
    event_del(tm); event_free(tm);
    return done;
}

TEST(DnsEgressGuard, ExemptionsRejectionsAndToggles) {
    const auto parsed = parse_doh_endpoints(default_doh_endpoints_text());
    ASSERT_TRUE(parsed.ok);
    const auto& doh = parsed.set;
    GuardConfig cfg;
    cfg.horizon_lan_dns_hosts.push_back(ip4(192, 168, 88, 1));

    // Exemptions: loopback, own protected socket, TUN DNS, horizon LAN DNS
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(127, 0, 0, 1), 53, false}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(127, 0, 0, 53), 853, false}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(8, 8, 8, 8), 853, true}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(1, 1, 1, 1), 443, true}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(10, 255, 0, 1), 53, false}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(10, 255, 0, 1), 853, false}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(192, 168, 88, 1), 53, false}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(192, 168, 88, 1), 853, false}, cfg, doh), GuardAction::Allow);

    // Non-exempt :53 and :853 blocked
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(8, 8, 8, 8), 53, false}, cfg, doh), GuardAction::RejectTcpRst);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(8, 8, 8, 8), 53, false}, cfg, doh), GuardAction::RejectPortUnreachable);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(1, 1, 1, 1), 853, false}, cfg, doh), GuardAction::RejectTcpRst);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(1, 1, 1, 1), 853, false}, cfg, doh), GuardAction::RejectPortUnreachable);

    // :443 DoH endpoints blocked vs shared Cloudflare & ordinary HTTPS allowed
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(1, 1, 1, 1), 443, false}, cfg, doh), GuardAction::RejectTcpRst);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(45, 90, 28, 55), 443, false}, cfg, doh), GuardAction::RejectPortUnreachable);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(76, 76, 2, 12), 443, false}, cfg, doh), GuardAction::RejectTcpRst);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(104, 16, 248, 249), 443, false}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(93, 184, 216, 34), 443, false}, cfg, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(1, 1, 1, 1), 80, false}, cfg, doh), GuardAction::Allow);

    // Toggles off
    GuardConfig relaxed = cfg;
    relaxed.block_client_doh = false;
    relaxed.enforce_local_dns = false;
    relaxed.block_wan_plaintext_dns = false;
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(1, 1, 1, 1), 443, false}, relaxed, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Udp, ip4(8, 8, 8, 8), 53, false}, relaxed, doh), GuardAction::Allow);
    EXPECT_EQ(evaluate_dns_egress_guard({GuardProto::Tcp, ip4(192, 168, 88, 1), 443, false}, cfg, doh), GuardAction::Allow);
}

TEST(UnboundGuards, CanaryNxdomainBlockAaaaAndAllowAResolution) {
    const fs::path dir = fs::path("/var/tmp") / ("awg-suite-guards-" + std::to_string(::getpid()));
    fs::create_directories(dir);
    EventLoop loop; ASSERT_TRUE(loop.ok());
    DotStubServer stub(loop, {StubCertMode::GoodSan, dir.string(), {}});
    ASSERT_TRUE(stub.ok());

    GuardConfig cfg;
    const std::string directives = render_unbound_guard_directives(cfg);
    EXPECT_NE(directives.find("do-ip6: no"), std::string::npos);
    EXPECT_NE(directives.find("block_aaaa"), std::string::npos);
    EXPECT_NE(directives.find("use-application-dns.net."), std::string::npos);

    const std::string ub_cfg = "server:\n    do-not-query-localhost: no\n    tls-upstream: yes\n"
        "    tls-cert-bundle: \"" + stub.bundle_path() + "\"\n"
        "forward-zone:\n    name: \".\"\n    forward-tls-upstream: yes\n"
        "    forward-addr: 127.0.0.1@" + std::to_string(stub.port()) + "#dot-stub.test\n";
    {
        UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
        ASSERT_TRUE(ctx.ok() && ctx.configure_from_text(ub_cfg, dir.string()) && apply_unbound_guards(ctx, cfg));
        AsyncDnsFront front(ctx);

        bool d_ca = false, d_c6 = false, d_aaaa = false, d_a = false;
        std::vector<std::uint8_t> r_ca, r_c6, r_aaaa, r_a;
        ASSERT_TRUE(front.resolve_wire_async(make_query(0x1001, "use-application-dns.net.", 1), [&](auto p) { r_ca = std::move(p); d_ca = true; }));
        ASSERT_TRUE(wait_until(loop, d_ca));
        ASSERT_GE(r_ca.size(), 12U); EXPECT_EQ(r_ca[3] & 0x0FU, 3U); EXPECT_EQ((r_ca[6] << 8) | r_ca[7], 0);

        ASSERT_TRUE(front.resolve_wire_async(make_query(0x1002, "use-application-dns.net.", 28), [&](auto p) { r_c6 = std::move(p); d_c6 = true; }));
        ASSERT_TRUE(wait_until(loop, d_c6));
        ASSERT_GE(r_c6.size(), 12U); EXPECT_EQ(r_c6[3] & 0x0FU, 3U); EXPECT_EQ((r_c6[6] << 8) | r_c6[7], 0);

        ASSERT_TRUE(front.resolve_wire_async(make_query(0x1003, "example.com.", 28), [&](auto p) { r_aaaa = std::move(p); d_aaaa = true; }));
        ASSERT_TRUE(wait_until(loop, d_aaaa));
        ASSERT_GE(r_aaaa.size(), 12U); EXPECT_EQ(r_aaaa[3] & 0x0FU, 0U); EXPECT_EQ((r_aaaa[6] << 8) | r_aaaa[7], 0);
        EXPECT_EQ(stub.queries_served(), 0ULL);

        ASSERT_TRUE(front.resolve_wire_async(make_query(0x1004, "example.com.", 1), [&](auto p) { r_a = std::move(p); d_a = true; }));
        ASSERT_TRUE(wait_until(loop, d_a));
        ASSERT_GE(r_a.size(), 16U); EXPECT_EQ(r_a[3] & 0x0FU, 0U); EXPECT_EQ((r_a[6] << 8) | r_a[7], 1);
        EXPECT_GE(stub.queries_served(), 1ULL);
    }
    fs::remove_all(dir);
}
}  // namespace
