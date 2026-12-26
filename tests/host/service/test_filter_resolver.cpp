#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "filter/filter.hpp"
#include "resolver/resolver.hpp"
#include "service/runtime_bridge.hpp"

namespace {
using awgcore::filter::DnsFilterEngine;
using awgcore::ports::Direction;
using awgcore::ports::IAsyncResolver;
using awgcore::ports::IClock;
using awgcore::ports::Proto;
using awgcore::service::FilteredAsyncResolver;
using awgcore::service::MutablePolicyDecider;

std::uint16_t rd16(const std::vector<std::uint8_t>& b, std::size_t o) { return static_cast<std::uint16_t>((std::uint16_t{b[o]} << 8) | b[o + 1]); }
std::uint32_t rd32(const std::vector<std::uint8_t>& b, std::size_t o) {
    return (std::uint32_t{b[o]} << 24) | (std::uint32_t{b[o + 1]} << 16) | (std::uint32_t{b[o + 2]} << 8) | b[o + 3];
}
void push16(std::vector<std::uint8_t>& out, std::uint16_t v) { out.push_back(static_cast<std::uint8_t>(v >> 8)); out.push_back(static_cast<std::uint8_t>(v & 0xFFU)); }
void push32(std::vector<std::uint8_t>& out, std::uint32_t v) { push16(out, static_cast<std::uint16_t>(v >> 16)); push16(out, static_cast<std::uint16_t>(v & 0xFFFFU)); }
void push_name(std::vector<std::uint8_t>& out, std::string_view name) {
    std::size_t pos = 0;
    while (pos < name.size()) {
        const std::size_t dot = name.find('.', pos);
        const std::size_t len = (dot == std::string_view::npos) ? (name.size() - pos) : (dot - pos);
        if (len > 0) {
            out.push_back(static_cast<std::uint8_t>(len));
            for (std::size_t i = 0; i < len; ++i) out.push_back(static_cast<std::uint8_t>(name[pos + i]));
        }
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    out.push_back(0);
}
std::vector<std::uint8_t> make_query(std::uint16_t id, std::string_view qname, std::uint16_t qtype) {
    std::vector<std::uint8_t> p;
    push16(p, id); push16(p, 0x0100U); push16(p, 1); push16(p, 0); push16(p, 0); push16(p, 0);
    push_name(p, qname); push16(p, qtype); push16(p, 1);
    return p;
}
std::vector<std::uint8_t> make_a_reply(std::uint16_t id, std::string_view qname, std::array<std::uint8_t, 4> ip) {
    std::vector<std::uint8_t> p;
    push16(p, id); push16(p, 0x8180U); push16(p, 1); push16(p, 1); push16(p, 0); push16(p, 0);
    push_name(p, qname); push16(p, 1); push16(p, 1);
    push_name(p, qname); push16(p, 1); push16(p, 1); push32(p, 120); push16(p, 4);
    p.insert(p.end(), ip.begin(), ip.end());
    return p;
}
std::vector<std::uint8_t> make_cname_reply(std::uint16_t id, std::string_view qname,
                                           std::string_view cname, std::array<std::uint8_t, 4> ip) {
    std::vector<std::uint8_t> p;
    push16(p, id); push16(p, 0x8180U); push16(p, 1); push16(p, 2); push16(p, 0); push16(p, 0);
    push_name(p, qname); push16(p, 1); push16(p, 1);
    push_name(p, qname); push16(p, 5); push16(p, 1); push32(p, 60);
    std::vector<std::uint8_t> cw; push_name(cw, cname);
    push16(p, static_cast<std::uint16_t>(cw.size())); p.insert(p.end(), cw.begin(), cw.end());
    push_name(p, cname); push16(p, 1); push16(p, 1); push32(p, 60); push16(p, 4);
    p.insert(p.end(), ip.begin(), ip.end());
    return p;
}
class FakeClock final : public IClock {
public:
    std::int64_t mono{100}, rt{14LL * 3600000LL + 5000LL};
    std::int64_t monotonic_ms() const noexcept override { return mono; }
    std::int64_t boottime_ms() const noexcept override { return mono; }
    std::int64_t realtime_ms() const noexcept override { return rt; }
};
class MockUpstream final : public IAsyncResolver {
public:
    int calls{0}; std::vector<std::uint8_t> next_reply, last_query;
    bool resolve_wire_async(std::span<const std::uint8_t> q, WireCb cb) noexcept override {
        ++calls; last_query.assign(q.begin(), q.end()); if (cb) cb(next_reply); return true;
    }
};

TEST(FilteredAsyncResolverTest, BlocksAdDomainsDirectlyWithZeroIpAndTtl60WithoutHittingUpstream) {
    DnsFilterEngine filter;
    ASSERT_TRUE(filter.load_rules("||ads.example.com^\n"));
    FakeClock clk;
    MockUpstream upstream;
    FilteredAsyncResolver resolver(upstream, filter, clk);

    std::vector<std::uint8_t> rep_a, rep_aaaa;
    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x1234U, "sub.ads.example.com", 1), [&](std::vector<std::uint8_t> r) { rep_a = std::move(r); }));
    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x1235U, "sub.ads.example.com", 28), [&](std::vector<std::uint8_t> r) { rep_aaaa = std::move(r); }));
    EXPECT_EQ(upstream.calls, 0);
    ASSERT_GE(rep_a.size(), 28U);
    EXPECT_EQ(rd16(rep_a, 0), 0x1234U); EXPECT_EQ(rd16(rep_a, 6), 1U);
    EXPECT_EQ(rd32(rep_a, rep_a.size() - 10), 60U); EXPECT_EQ(rd32(rep_a, rep_a.size() - 4), 0U);
    ASSERT_GE(rep_aaaa.size(), 40U);
    EXPECT_EQ(rd16(rep_aaaa, 6), 1U); EXPECT_EQ(rd32(rep_aaaa, rep_aaaa.size() - 22), 60U);
    for (std::size_t i = rep_aaaa.size() - 16; i < rep_aaaa.size(); ++i) EXPECT_EQ(rep_aaaa[i], 0U);

    const auto st = filter.stats();
    EXPECT_EQ(st.total_queries, 2U); EXPECT_EQ(st.blocked_today, 2U); EXPECT_EQ(st.hourly_blocked[14], 2U);
    const std::string log = filter.recent_log_json(8);
    EXPECT_NE(log.find("\"qname\":\"sub.ads.example.com\""), std::string::npos);
    EXPECT_NE(log.find("\"action\":\"block\""), std::string::npos);
}

TEST(FilteredAsyncResolverTest, AllowsExceptionAndRespectsImportantOverrideAndDnsRewrite) {
    DnsFilterEngine filter;
    ASSERT_TRUE(filter.load_rules(
        "||ads.example.com^\n"
        "@@||ok.ads.example.com^\n"
        "@@||imp.example.com^\n"
        "||imp.example.com^$important\n"
        "||rw.example.com^$dnsrewrite=203.0.113.9\n"));
    FakeClock clk;
    MockUpstream upstream;
    upstream.next_reply = make_a_reply(0x2222U, "ok.ads.example.com", {1, 2, 3, 4});
    FilteredAsyncResolver resolver(upstream, filter, clk);

    std::vector<std::uint8_t> ok_rep, imp_rep, rw_rep;
    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x2222U, "ok.ads.example.com", 1), [&](std::vector<std::uint8_t> r) { ok_rep = std::move(r); }));
    EXPECT_EQ(upstream.calls, 1); ASSERT_GE(ok_rep.size(), 16U);
    EXPECT_EQ(ok_rep[ok_rep.size() - 4], 1U); EXPECT_EQ(ok_rep[ok_rep.size() - 1], 4U);

    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x2223U, "imp.example.com", 1), [&](std::vector<std::uint8_t> r) { imp_rep = std::move(r); }));
    EXPECT_EQ(upstream.calls, 1); ASSERT_GE(imp_rep.size(), 28U); EXPECT_EQ(rd32(imp_rep, imp_rep.size() - 4), 0U);

    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x2224U, "rw.example.com", 1), [&](std::vector<std::uint8_t> r) { rw_rep = std::move(r); }));
    EXPECT_EQ(upstream.calls, 1); ASSERT_GE(rw_rep.size(), 16U);
    EXPECT_EQ(rw_rep[rw_rep.size() - 4], 203U); EXPECT_EQ(rw_rep[rw_rep.size() - 1], 9U);

    const auto st = filter.stats();
    EXPECT_EQ(st.allowed_today, 1U); EXPECT_EQ(st.blocked_today, 1U); EXPECT_EQ(st.rewritten_today, 1U);
}

TEST(FilteredAsyncResolverTest, CnameUncloakingOverridesAllowedUpstreamReplyToZeroIp) {
    DnsFilterEngine filter;
    ASSERT_TRUE(filter.load_rules("||ads.doubleclick.net^\n"));
    FakeClock clk;
    MockUpstream upstream;
    upstream.next_reply = make_cname_reply(0x3333U, "track.example.com", "ads.doubleclick.net", {198, 51, 100, 5});
    MutablePolicyDecider policy;
    ASSERT_TRUE(policy.configure_from_json("{\"tunnel_active\":true,\"domains\":[{\"suffix\":\"example.com\",\"dir\":\"direct\"}]}"));
    FilteredAsyncResolver resolver(upstream, filter, clk, &policy);

    std::vector<std::uint8_t> rep;
    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x3333U, "track.example.com", 1),
                                            [&](std::vector<std::uint8_t> r) { rep = std::move(r); }));
    EXPECT_EQ(upstream.calls, 1);
    ASSERT_GE(rep.size(), 28U);
    EXPECT_EQ(rd16(rep, 0), 0x3333U);
    EXPECT_EQ(rd16(rep, 6), 1U);
    EXPECT_EQ(rd32(rep, rep.size() - 10), 60U);
    EXPECT_EQ(rd32(rep, rep.size() - 4), 0U);
    EXPECT_EQ(policy.decide({0xC6336405U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    const std::string log = filter.recent_log_json(4);
    EXPECT_NE(log.find("\"action\":\"block\""), std::string::npos);
    EXPECT_NE(log.find("\"rule_text\":\"||ads.doubleclick.net^\""), std::string::npos);
}

TEST(FilteredAsyncResolverTest, AllowedDnsQueryLearnsPolicyIpAndUpdatesMutablePolicyDecider) {
    DnsFilterEngine filter;
    ASSERT_TRUE(filter.load_rules("||ads.example.com^\n"));
    FakeClock clk;
    MockUpstream upstream;
    MutablePolicyDecider policy;
    const std::string cfg =
        "{\"tunnel_active\":true,\"kill_switch\":false,\"bypass_lan\":true,"
        "\"trusted_horizon\":false,\"ru_tld_bypass\":true,"
        "\"apps\":[{\"uid\":10042,\"dir\":\"direct\"}],"
        "\"domains\":[{\"suffix\":\".split-direct.example.org.\",\"dir\":\"direct\"},"
        "{\"suffix\":\"vpn-only.example.org\",\"dir\":\"vpn\"}],"
        "\"cidrs\":[{\"cidr\":\"198.51.100.0/24\",\"dir\":\"direct\"},"
        "{\"cidr\":\"203.0.113.0/24\",\"dir\":\"vpn\"}]}";
    ASSERT_TRUE(policy.configure_from_json(cfg));
    EXPECT_FALSE(policy.configure_from_json("{bad json"));

    FilteredAsyncResolver resolver(upstream, filter, clk, &policy);
    upstream.next_reply = make_a_reply(0x4441U, "api.split-direct.example.org", {93, 184, 216, 34});
    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x4441U, "api.split-direct.example.org", 1),
                                            [](std::vector<std::uint8_t>) {}));
    upstream.next_reply = make_a_reply(0x4442U, "portal.gov.ru", {77, 88, 55, 60});
    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x4442U, "portal.gov.ru", 1),
                                            [](std::vector<std::uint8_t>) {}));

    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10099}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0x4D58373CU, 443, Proto::Tcp, 10099}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0x01010101U, 443, Proto::Tcp, 10042}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0x01010101U, 443, Proto::Tcp, 10099}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0xC6336407U, 443, Proto::Tcp, 10099}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0xCB007107U, 443, Proto::Tcp, 10099}).dir, Direction::Vpn);

    policy.set_horizon_trusted(true);
    const std::string exp_block = policy.explain_json("sub.ads.example.com", 443, Proto::Tcp, 10099, &filter);
    EXPECT_NE(exp_block.find("\"direction\":\"block\""), std::string::npos);
    EXPECT_NE(exp_block.find("\"filter_action\":\"block\""), std::string::npos);
    EXPECT_NE(exp_block.find("\"trusted_horizon\":true"), std::string::npos);

    const std::string exp_ip = policy.explain_json("198.51.100.7", 443, Proto::Tcp, 10099, &filter);
    EXPECT_NE(exp_ip.find("\"is_ip\":true"), std::string::npos);
    EXPECT_NE(exp_ip.find("\"direction\":\"direct\""), std::string::npos);

    const std::string exp_dom = policy.explain_json("sub.vpn-only.example.org", 443, Proto::Tcp, 10099, &filter);
    EXPECT_NE(exp_dom.find("\"direction\":\"vpn\""), std::string::npos);
    EXPECT_NE(exp_dom.find("\"rule\":\"domain_rule\""), std::string::npos);
}

TEST(MutablePolicyDeciderTest, PreservesAndParsesTunnelDnsWanDotHorizonDnsAndTunnelActive) {
    MutablePolicyDecider policy;
    ASSERT_TRUE(policy.configure_from_json(
        "{\"tunnel_active\":true,"
        "\"tunnel_dns\":[\"10.8.0.1\"],"
        "\"wan_dot\":[\"1.1.1.1\"],"
        "\"horizon_dns\":[\"192.168.1.1\"]}"));

    const auto td0 = policy.decide({0x0A080001U, 53, Proto::Udp, -1});
    EXPECT_EQ(td0.dir, Direction::Vpn);
    EXPECT_EQ(td0.rule, "tunnel_internal_dns");
    const auto dot0 = policy.decide({0x01010101U, 853, Proto::Tcp, -1});
    EXPECT_EQ(dot0.dir, Direction::Direct);
    EXPECT_EQ(dot0.rule, "own_upstream_dot");

    // Partial UI update (e.g. AppRouteMode.ONLY_SELECTED) omits tunnel_active and DNS arrays.
    ASSERT_TRUE(policy.configure_from_json("{\"default_vpn\":false,\"trusted_horizon\":true}"));

    const auto td1 = policy.decide({0x0A080001U, 53, Proto::Udp, -1});
    EXPECT_EQ(td1.dir, Direction::Vpn);
    EXPECT_EQ(td1.rule, "tunnel_internal_dns");
    const auto dot1 = policy.decide({0x01010101U, 853, Proto::Tcp, -1});
    EXPECT_EQ(dot1.dir, Direction::Direct);
    EXPECT_EQ(dot1.rule, "own_upstream_dot");
    const auto hz1 = policy.decide({0xC0A80101U, 53, Proto::Udp, -1});
    EXPECT_EQ(hz1.dir, Direction::Direct);
    EXPECT_EQ(hz1.rule, "horizon_lan_dns");
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, -1}).dir, Direction::Direct);

    // Comma-separated string format for tunnel_dns (used by JNI/service) replaces tunnel_dns.
    ASSERT_TRUE(policy.configure_from_json("{\"default_vpn\":false,\"tunnel_dns\":\"10.8.0.2, 10.8.0.3\"}"));
    EXPECT_EQ(policy.decide({0x0A080002U, 53, Proto::Udp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0x0A080001U, 53, Proto::Udp, -1}).dir, Direction::Direct);

    // Explicit tunnel_active: false overrides preserved state.
    ASSERT_TRUE(policy.configure_from_json("{\"tunnel_active\":false,\"default_vpn\":true}"));
    EXPECT_EQ(policy.decide({0x0A080001U, 53, Proto::Udp, -1}).dir, Direction::Direct);
}

TEST(MutablePolicyDeciderTest, BypassLanKeepsInternalVpnSubnetsInTunnelWhenActive) {
    MutablePolicyDecider policy;
    ASSERT_TRUE(policy.configure_from_json("{\"tunnel_active\":true,\"bypass_lan\":true,\"default_vpn\":true}"));
    EXPECT_EQ(policy.decide({0xC0A8010AU, 443, Proto::Tcp, -1}).rule, "local_subnets_v4");
    EXPECT_EQ(policy.decide({0x0A000005U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0xAC100501U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0x64400001U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);

    // If tun_ipv4 or tunnel_dns is inside 192.168.0.0/16, do not bypass 192.168.0.0/16 either.
    ASSERT_TRUE(policy.configure_from_json(
        "{\"tunnel_active\":true,\"bypass_lan\":true,\"default_vpn\":true,\"tun_ipv4\":\"192.168.99.2\"}"));
    EXPECT_EQ(policy.decide({0xC0A8010AU, 443, Proto::Tcp, -1}).dir, Direction::Vpn);

    // Kill switch blocks non-local traffic when tunnel is down.
    ASSERT_TRUE(policy.configure_from_json(
        "{\"tunnel_active\":false,\"kill_switch\":true,\"default_vpn\":true,\"wan_dot\":[\"1.1.1.1\"]}"));
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, -1}).dir, Direction::Block);
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, -1}).rule, "kill_switch_block");
    EXPECT_EQ(policy.decide({0x7F000001U, 53, Proto::Udp, -1}).dir, Direction::Local);
    EXPECT_EQ(policy.decide({0x01010101U, 853, Proto::Tcp, -1}).rule, "own_upstream_dot");

    // Ru TLD bypass covers .ru, .su, xn--p1ai.
    ASSERT_TRUE(policy.configure_from_json("{\"tunnel_active\":true,\"ru_tld_bypass\":true,\"default_vpn\":true}"));
    EXPECT_NE(policy.explain_json("example.su", 443, Proto::Tcp, -1).find("\"direction\":\"direct\""), std::string::npos);
    EXPECT_NE(policy.explain_json("example.xn--p1ai", 443, Proto::Tcp, -1).find("\"direction\":\"direct\""), std::string::npos);
}

TEST(PolicyIntervalsTest, CoalescedLogNLookupAndAutoRuDomainLearning) {
    awgcore::policy::Rules r;
    r.tunnel_active = true;
    r.default_vpn = true;
    r.ru_tld_bypass = true;
    for (std::uint32_t i = 0; i < 10000U; ++i) {
        r.direct.push_back({0x05000000U + (i << 8U), 0xFFFFFF00U});
    }
    r.direct.push_back({0xB9168600U, 0xFFFFFF00U});
    r.learn("cdn1.ozonusercontent.com", 0xB916860AU);
    r.learn("cf.example.com", 0x68100001U);

    awgcore::policy::PolicyEngine eng(r);
    EXPECT_EQ(eng.decide({0x05000001U, 443, Proto::Tcp, -1}).dir, Direction::Direct);
    EXPECT_EQ(eng.decide({0x05000001U, 443, Proto::Tcp, -1}).rule, "ru_bypass_v4");
    EXPECT_EQ(eng.decide({0x05270FFFU, 443, Proto::Tcp, -1}).dir, Direction::Direct);
    EXPECT_EQ(eng.decide({0x05271000U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(eng.decide({0x04FFFFFFU, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(eng.decide({0xB91686FFU, 443, Proto::Tcp, -1}).dir, Direction::Direct);
    EXPECT_EQ(eng.decide({0xB9168700U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_FALSE(r.auto_ru_domains.empty());
    EXPECT_EQ(r.auto_ru_domains.front(), "cdn1.ozonusercontent.com");

    std::vector<std::uint8_t> small_blob(8U, 0U);
    EXPECT_TRUE(awgcore::policy::parse_packed_ru_intervals(small_blob).empty());
    std::vector<std::uint8_t> big_blob;
    big_blob.reserve(1000U * 8U);
    for (std::uint32_t i = 0; i < 1000U; ++i) {
        const std::uint32_t lo = 0x5B000000U + (i << 9U);
        const std::uint32_t hi = lo + 0xFFU;
        push32(big_blob, lo);
        push32(big_blob, hi);
    }
    const auto parsed = awgcore::policy::parse_packed_ru_intervals(big_blob);
    EXPECT_EQ(parsed.size(), 1000U);
    EXPECT_TRUE(awgcore::policy::contains_interval(parsed, 0x5B000042U));
    EXPECT_FALSE(awgcore::policy::contains_interval(parsed, 0x5B000105U));
}

TEST(MutablePolicyDeciderTest, BlocksClientDohDoqAndRoutesRuSplitDns) {
    MutablePolicyDecider policy;
    ASSERT_TRUE(policy.configure_from_json(
        "{\"tunnel_active\":true,\"ru_tld_bypass\":true,\"default_vpn\":true,"
        "\"wan_dot\":[\"1.1.1.1\"],"
        "\"domains\":[{\"suffix\":\"ozonusercontent.com\",\"dir\":\"direct\"},"
        "{\"suffix\":\"force-vpn.ru\",\"dir\":\"vpn\"}]}"));
    policy.set_block_client_doh(true);
    // 8.8.8.8:443 TCP/UDP and 1.1.1.1:443 TCP/UDP blocked; own_upstream_dot 1.1.1.1:853 TCP allowed; normal IP:443 VPN.
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, -1}).rule, "client_doh_block");
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Udp, -1}).rule, "client_doh_block");
    EXPECT_EQ(policy.decide({0x01010101U, 443, Proto::Tcp, -1}).rule, "client_doh_block");
    EXPECT_EQ(policy.decide({0x4D580808U, 443, Proto::Udp, -1}).rule, "client_doh_block");  // 77.88.8.8
    EXPECT_EQ(policy.decide({0x01010101U, 853, Proto::Tcp, -1}).rule, "own_upstream_dot");
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    policy.set_block_client_doh(false);
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);

    // Split-DNS routing decision.
    EXPECT_TRUE(policy.should_resolve_direct("www.ozon.ru."));
    EXPECT_TRUE(policy.should_resolve_direct("cdn1.ozonusercontent.com"));
    EXPECT_FALSE(policy.should_resolve_direct("sub.force-vpn.ru"));
    EXPECT_FALSE(policy.should_resolve_direct("www.google.com"));

    // Packed RU interval persistence + auto-discovered non-.ru domain JSON.
    std::vector<awgcore::policy::IpInterval> ru{{0xB9168600U, 0xB91686FFU}};
    EXPECT_EQ(policy.set_ru_intervals(ru), 1U);
    EXPECT_EQ(policy.decide({0xB9168610U, 443, Proto::Tcp, -1}).rule, "ru_bypass_v4");
    policy.learn_answer("static.example-ru.net", make_a_reply(0x10U, "static.example-ru.net", {185, 22, 134, 22}));
    EXPECT_NE(policy.auto_ru_domains_json().find("static.example-ru.net"), std::string::npos);
    EXPECT_TRUE(policy.should_resolve_direct("static.example-ru.net"));
}

TEST(MutablePolicyAndFilterRegressionTest, TunnelDotExemptUnicodeJsonDomainFlipCnameRewriteAndQnameValidation) {
    MutablePolicyDecider policy;
    ASSERT_TRUE(policy.configure_from_json("{\"tunnel_active\":true,\"default_vpn\":true}"));
    policy.set_block_client_doh(true);
    EXPECT_EQ(policy.decide({0x01010101U, 853, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0x01010101U, 853, Proto::Tcp, -1}).rule, "tunnel_internal_dns");
    EXPECT_EQ(policy.decide({0x01010101U, 443, Proto::Tcp, -1}).rule, "client_doh_block");
    EXPECT_EQ(policy.decide({0x08080808U, 853, Proto::Tcp, -1}).rule, "client_doh_block");
    EXPECT_NE(policy.explain_json("1.1.1.1", 853, Proto::Tcp, -1).find("\"rule\":\"tunnel_internal_dns\""), std::string::npos);

    ASSERT_TRUE(policy.configure_from_json(
        "{\"tunnel_active\":true,\"ru_tld_bypass\":true,\"default_vpn\":true,"
        "\"domains\":[{\"suffix\":\"fl\\u0069p.example\",\"dir\":\"direct\"}]}"));
    policy.learn_answer("flip.example", make_a_reply(1U, "flip.example", {93, 184, 216, 34}));
    policy.learn_answer("gov.ru", make_a_reply(2U, "gov.ru", {77, 88, 55, 60}));
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, -1}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0x4D58373CU, 443, Proto::Tcp, -1}).dir, Direction::Direct);

    ASSERT_TRUE(policy.configure_from_json(
        "{\"tunnel_active\":true,\"ru_tld_bypass\":false,\"default_vpn\":true,"
        "\"domains\":[{\"suffix\":\"flip.example\",\"dir\":\"vpn\"}]}"));
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, -1}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0x4D58373CU, 443, Proto::Tcp, -1}).dir, Direction::Vpn);

    DnsFilterEngine filter;
    ASSERT_TRUE(filter.load_rules("||bad.example.com^$dnsrewrite=NOERROR;CNAME;safe.example.net\n"));
    FakeClock clk;
    MockUpstream upstream;
    upstream.next_reply = make_a_reply(0x7777U, "safe.example.net", {203, 0, 113, 42});
    FilteredAsyncResolver resolver(upstream, filter, clk, &policy);
    std::vector<std::uint8_t> cname_rep;
    ASSERT_TRUE(resolver.resolve_wire_async(make_query(0x7777U, "bad.example.com", 1),
                                            [&](std::vector<std::uint8_t> r) { cname_rep = std::move(r); }));
    EXPECT_EQ(upstream.calls, 1);
    const auto uq = awgcore::resolver::parse_dns_query(upstream.last_query);
    ASSERT_TRUE(uq.has_value());
    EXPECT_EQ(uq->qname, "safe.example.net");
    ASSERT_GE(cname_rep.size(), 32U);
    EXPECT_EQ(rd16(cname_rep, 6), 2U);

    std::vector<std::uint8_t> bad_nul = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a', 'd', 0, 'o', 'k', 0, 0, 1, 0, 1};
    std::vector<std::uint8_t> bad_dot = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a', '.', 'c', 'o', 'm', 0, 0, 1, 0, 1};
    EXPECT_FALSE(awgcore::resolver::parse_dns_query(bad_nul).has_value());
    EXPECT_FALSE(awgcore::resolver::parse_dns_query(bad_dot).has_value());

    std::vector<std::uint8_t> span_blob;
    push32(span_blob, 0xC0A7FF00U); push32(span_blob, 0xC0A90001U);  // spans 192.168.0.0/16
    for (std::uint32_t i = 0; i < 1000U; ++i) {
        const std::uint32_t lo = 0x5B000000U + (i << 9U);
        push32(span_blob, lo); push32(span_blob, lo + 0xFFU);
    }
    const auto parsed = awgcore::policy::parse_packed_ru_intervals(span_blob);
    EXPECT_EQ(parsed.size(), 1000U);
    EXPECT_FALSE(awgcore::policy::contains_interval(parsed, 0xC0A80101U));
}

TEST(MutablePolicyAndFilterRegressionTest, ApplyPolicyFilesEndToEndCarvingIdnaAndAppSplit) {
    MutablePolicyDecider policy;
    EXPECT_FALSE(policy.has_app_rules());
    policy.set_ru_intervals({{0xC6336400U, 0xC63364FFU}});  // 198.51.100.0/24

    std::string err;
    const bool ok = policy.apply_policy_files(
        "default_mode = vpn\nru_bypass_enabled = true\nru_tld_bypass = true\nkill_switch = true\n",
        "vpn 198.51.100.128/25\ndirect \xd0\xbf\xd1\x80\xd0\xb8\xd0\xbc\xd0\xb5\xd1\x80.\xd1\x80\xd1\x84\nvpn google.com\n",
        "direct com.example.localapp\nvpn com.example.vpnapp\n",
        "exclude",
        "203.0.113.0/24, vpn 192.0.2.0/24",
        /*tunnel_active=*/true,
        /*horizon_trusted=*/false,
        /*horizon_standby_home_gateway=*/false,
        [](std::string_view pkg) -> std::optional<std::int32_t> {
            if (pkg == "com.example.localapp") return 10501;
            if (pkg == "com.example.vpnapp") return 10502;
            return std::nullopt;
        },
        &err);
    ASSERT_TRUE(ok) << err;
    EXPECT_TRUE(policy.has_app_rules());

    EXPECT_EQ(policy.decide({0xC6336405U, 443, Proto::Tcp, -1}).rule, "ru_bypass_v4");
    EXPECT_EQ(policy.decide({0xC6336485U, 443, Proto::Tcp, -1}).rule, "vpn_override_v4");
    EXPECT_EQ(policy.decide({0xCB007105U, 443, Proto::Tcp, -1}).rule, "profile_split_v4");
    EXPECT_EQ(policy.decide({0xC0000205U, 443, Proto::Tcp, -1}).rule, "vpn_override_v4");
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, 10501}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0x08080808U, 443, Proto::Tcp, 10501}).rule, "app_split");
    EXPECT_EQ(policy.decide({0xC6336405U, 443, Proto::Tcp, 10502}).dir, Direction::Vpn);
    EXPECT_EQ(policy.decide({0xC6336405U, 443, Proto::Tcp, 10502}).rule, "app_split");
    EXPECT_TRUE(policy.should_resolve_direct("xn--e1afmkfd.xn--p1ai"));
    EXPECT_FALSE(policy.should_resolve_direct("google.com"));

    // P0-1 regression: applying only direct-exceptions.conf preserves kill_switch, DoH guard, apps, and RU TLD bypass.
    policy.set_block_client_doh(true);
    ASSERT_TRUE(policy.apply_policy_files(
        "", "vpn extra.example.test\n", "", "ru-bypass", "",
        true, false, false, nullptr, &err)) << err;
    EXPECT_TRUE(policy.snapshot_rules().kill_switch);
    EXPECT_TRUE(policy.snapshot_rules().ru_tld_bypass);
    EXPECT_TRUE(policy.block_client_doh());
    EXPECT_TRUE(policy.has_app_rules());

    // P0-2 regression: trusted horizon local_zone routes direct & populates horizon_lan_dns.
    policy.set_horizon_state(true, "lan", {"198.51.100.1"});
    EXPECT_TRUE(policy.should_resolve_direct("nas.lan"));
    const auto hdns = policy.decide({0xC6336401U, 53, Proto::Udp, -1});
    EXPECT_EQ(hdns.dir, Direction::Direct);
    EXPECT_EQ(hdns.rule, "horizon_lan_dns");
    policy.set_horizon_state(false, "", {});
    EXPECT_FALSE(policy.should_resolve_direct("nas.lan"));

    // M7-001: L4 per-app Wi-Fi/LTE anti-tracking firewall + pause passthrough.
    policy.set_firewall_rules({{10777, awgcore::policy::FirewallAction::Allow, true, false}});
    policy.set_net_transport(awgcore::policy::NetTransport::Cellular);
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10777}).dir, Direction::Block);
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10777}).rule, "app_firewall_cellular_block");
    const std::string exp_fw = policy.explain_json("93.184.216.34", 443, Proto::Tcp, 10777);
    EXPECT_NE(exp_fw.find("\"direction\":\"block\""), std::string::npos) << exp_fw;
    EXPECT_NE(exp_fw.find("\"rule\":\"app_firewall_cellular_block\""), std::string::npos) << exp_fw;
    policy.set_net_transport(awgcore::policy::NetTransport::Wifi);
    EXPECT_NE(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10777}).dir, Direction::Block);

    policy.set_pause_passthrough(true);
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, -1}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, -1}).rule, "pause_passthrough");
    const std::string exp_pause = policy.explain_json("93.184.216.34", 443, Proto::Tcp, -1);
    EXPECT_NE(exp_pause.find("\"direction\":\"direct\""), std::string::npos) << exp_pause;
    EXPECT_NE(exp_pause.find("\"rule\":\"pause_passthrough\""), std::string::npos) << exp_pause;

    // P1-4: action=vpn yields to pause_passthrough, while action=block still blocks during pause.
    policy.set_firewall_rules({
        {10778, awgcore::policy::FirewallAction::Vpn, true, true},
        {10779, awgcore::policy::FirewallAction::Block, true, true},
    });
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10778}).dir, Direction::Direct);
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10778}).rule, "pause_passthrough");
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10779}).dir, Direction::Block);
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, 10779}).rule, "app_firewall_block");
    EXPECT_NE(policy.explain_json("93.184.216.34", 443, Proto::Tcp, 10778).find("\"rule\":\"pause_passthrough\""), std::string::npos);

    // P0-1: monotonic pause deadline expires automatically in decide() and explain_json().
    FakeClock clk;
    clk.mono = 1000;
    ASSERT_TRUE(policy.configure_from_json("{\"tunnel_active\":false,\"kill_switch\":true,\"default_vpn\":true}"));
    policy.set_pause_until_mono_ms(5000, &clk);
    EXPECT_TRUE(policy.is_pause_active());
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, -1}).rule, "pause_passthrough");
    clk.mono = 5000;
    EXPECT_FALSE(policy.is_pause_active());
    EXPECT_EQ(policy.decide({0x5DB8D822U, 443, Proto::Tcp, -1}).rule, "kill_switch_block");
    EXPECT_NE(policy.explain_json("93.184.216.34", 443, Proto::Tcp, -1).find("\"rule\":\"kill_switch_block\""), std::string::npos);
    policy.set_pause_passthrough(false);
}
}  // namespace
