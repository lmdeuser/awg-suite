#include <string>
#include <vector>
#include <gtest/gtest.h>
#include "resolver/forward.hpp"

namespace {
using namespace awgcore::resolver;

TEST(ForwardUpstreamSpec, ParsesValidAndRejectsInvalid) {
    const auto u1 = parse_upstream_spec("1.1.1.1@853#cloudflare-dns.com");
    ASSERT_TRUE(u1.has_value());
    EXPECT_EQ(u1->ip, "1.1.1.1"); EXPECT_EQ(u1->port, std::uint16_t{853});
    EXPECT_EQ(u1->tls_sni, "cloudflare-dns.com"); EXPECT_TRUE(u1->is_dot());
    EXPECT_EQ(u1->to_unbound_addr(), "1.1.1.1@853#cloudflare-dns.com");
    EXPECT_EQ(u1->to_plain_unbound_addr(), "1.1.1.1");
    const auto u2 = parse_upstream_spec("[2606:4700:4700::1111]#ONE.ONE.ONE.ONE.");
    ASSERT_TRUE(u2.has_value());
    EXPECT_EQ(u2->ip, "2606:4700:4700::1111"); EXPECT_EQ(u2->port, std::uint16_t{853}); EXPECT_EQ(u2->tls_sni, "one.one.one.one");
    EXPECT_EQ(parse_upstream_spec("10.8.0.1@5353")->to_plain_unbound_addr(), "10.8.0.1@5353");
    for (const char* bad : {"doh://1.1.1.1/dns-query", "doq://dns.quad9.net", "not-an-ip", "1.1.1.1@0",
                            "1.1.1.1@70000", "1.1.1.1@abc", "1.1.1.1#bad_host", "1.1.1.1#localhost",
                            "127.0.0.1@853", "0.0.0.0", "169.254.1.1", "224.0.0.1"})
        EXPECT_FALSE(parse_upstream_spec(bad).has_value()) << bad;
}
TEST(ForwardTunnelDns, ClassifiesAndExcludesHorizonLan) {
    for (const char* ok : {"10.8.0.1", "172.16.0.1@53", "192.168.1.1", "100.64.0.1", "fd00::1"})
        EXPECT_TRUE(is_internal_tunnel_dns(ok)) << ok;
    for (const char* no : {"1.1.1.1", "8.8.8.8", "127.0.0.1", "169.254.1.1", "224.0.0.1", "::1", "fe80::1", "bad"})
        EXPECT_FALSE(is_internal_tunnel_dns(no)) << no;
    const auto sel = select_internal_tunnel_dns(
        {"192.168.1.1", "10.8.0.1", "100.64.0.1", "1.1.1.1", "fd00::1", "10.8.0.1"}, {"192.168.1.1@53"}, true);
    ASSERT_EQ(sel.size(), 2U); EXPECT_EQ(sel[0], "10.8.0.1"); EXPECT_EQ(sel[1], "100.64.0.1");
}
TEST(ForwardRootSelection, DotDefaultsAndFallbackGateway) {
    const auto def = select_root_dot_upstreams({}, true, "192.168.1.1", false, false);
    ASSERT_EQ(def.size(), 4U); EXPECT_EQ(def[0].ip, "1.1.1.1");
    const auto custom = select_root_dot_upstreams(
        {*parse_upstream_spec("9.9.9.9@853#dns.quad9.net"), *parse_upstream_spec("2620:fe::fe@853#dns.quad9.net")},
        false, "192.168.1.1", true, true);
    ASSERT_EQ(custom.size(), 1U); EXPECT_EQ(custom[0].ip, "9.9.9.9");
    const auto gw = select_root_dot_upstreams({}, false, "192.168.1.1", false, false);
    ASSERT_EQ(gw.size(), 1U); EXPECT_EQ(gw[0].ip, "192.168.1.1"); EXPECT_FALSE(gw[0].is_dot());
}
TEST(ForwardRender, RendersGuardsHorizonSplitTunnelAndLoopbackTcp) {
    ForwardPlan p;
    p.tunnel_active = true; p.tunnel_loopback_mode = true; p.tunnel_loopback_port = 15353;
    p.disable_ipv6 = true; p.dot_enabled = false; p.tls_cert_bundle = "/data/ca.pem";
    p.horizon_trusted = true; p.horizon_local_zone = "home.arpa.";
    p.horizon_local_dns_servers = {"192.168.88.1@853#gw.home.arpa"};
    p.split_domains = {"corp.example"}; p.split_upstreams = {"77.88.8.8@853#common.dot.dns.yandex.net"};
    const std::string cfg = render_forward_config(p);
    EXPECT_NE(cfg.find("do-ip6: no"), std::string::npos);
    EXPECT_NE(cfg.find("local-zone: \".\" block_aaaa"), std::string::npos);
    EXPECT_NE(cfg.find("local-zone: \"use-application-dns.net.\" always_nxdomain"), std::string::npos);
    EXPECT_NE(cfg.find("tcp-upstream: yes"), std::string::npos);
    EXPECT_NE(cfg.find("tls-cert-bundle: \"/data/ca.pem\""), std::string::npos);
    EXPECT_NE(cfg.find("domain-insecure: \"home.arpa.\""), std::string::npos);
    EXPECT_NE(cfg.find("local-zone: \"home.arpa.\" block_aaaa"), std::string::npos);
    EXPECT_NE(cfg.find("local-zone: \"lan.\" always_nxdomain"), std::string::npos);
    EXPECT_NE(cfg.find("forward-addr: 192.168.88.1\n"), std::string::npos);
    EXPECT_NE(cfg.find("forward-addr: 77.88.8.8\n"), std::string::npos);
    EXPECT_NE(cfg.find("forward-tls-upstream: yes\n    forward-addr: 127.0.0.1@15353#cloudflare-dns.com"), std::string::npos);
    p.tunnel_loopback_mode = false; p.tunnel_dns = {"10.8.0.1"};
    EXPECT_NE(render_forward_config(p).find("forward-addr: 10.8.0.1\n"), std::string::npos);
}
}  // namespace
