#include <gtest/gtest.h>
#include "ctrl/explain.hpp"

namespace {
using namespace awgcore::ctrl;
using namespace awgcore::policy;

TEST(CtrlExplainTest, ExplainsDnsZonesAndPrecedence) {
    DnsExplainInput in;
    in.domain = "nas.lan.";
    in.horizon_trusted = true;
    in.horizon_local_zone = "lan";
    in.horizon_local_dns = {"198.51.100.1"};
    in.horizon_sealed_zones = {"corp.internal"};
    in.split_dns_domains = {"gosuslugi.ru"};
    in.split_dns_upstreams = {"77.88.8.8@853#common.dot.dns.yandex.net"};
    in.root_dot_upstreams = {"1.1.1.1@853#cloudflare-dns.com"};
    in.tunnel_active = true;
    in.tunnel_dns = {"10.8.1.1"};
    in.ru_tld_bypass_active = true;
    in.vpn_domains = {"google.com"};
    in.direct_domains = {"ozon.ru"};

    auto r_lan = explain_dns_domain(in);
    EXPECT_EQ(r_lan.zone, "horizon_local");
    EXPECT_EQ(r_lan.egress, "lan");

    in.domain = "app.corp.internal";
    auto r_sealed = explain_dns_domain(in);
    EXPECT_EQ(r_sealed.zone, "horizon_sealed");
    EXPECT_EQ(r_sealed.egress, "local_nxdomain");

    in.domain = "lk.gosuslugi.ru";
    auto r_split = explain_dns_domain(in);
    EXPECT_EQ(r_split.zone, "split_dns");
    EXPECT_EQ(r_split.egress, "wan_dot");
    EXPECT_EQ(r_split.dns_nft_direction, "ru_tld");

    in.domain = "www.google.com";
    auto r_tun = explain_dns_domain(in);
    EXPECT_EQ(r_tun.zone, "tunnel_internal_dns");
    EXPECT_EQ(r_tun.egress, "vpn_dns");
    EXPECT_EQ(r_tun.dns_nft_direction, "vpn");
    EXPECT_EQ(r_tun.dns_nft_matched_domain, "google.com");

    in.tunnel_active = false;
    in.horizon_standby_home_gateway = true;
    auto r_home = explain_dns_domain(in);
    EXPECT_EQ(r_home.zone, "home_gateway_root");
    EXPECT_EQ(r_home.egress, "lan");
}

TEST(CtrlExplainTest, EvaluatesPolicyDecisionAndRendersJson) {
    Rules rules;
    rules.tunnel_active = true;
    rules.default_vpn = true;
    rules.ru_tld_bypass = true;
    rules.direct_intervals = {{0xCB007100U, 0xCB0071FFU}};  // 203.0.113.0/24 (RFC 5737)
    PolicyEngine engine(rules);

    DnsExplainInput dns;
    dns.tunnel_active = true;
    dns.vpn_domains = {"google.com"};
    dns.ru_tld_bypass_active = true;
    dns.root_dot_upstreams = {"1.1.1.1@853#cloudflare-dns.com"};

    const auto exp_vpn = evaluate_policy_decision("google.com", engine, dns);
    EXPECT_EQ(exp_vpn.direction, "vpn");
    EXPECT_EQ(exp_vpn.matched_rule, "vpn_domains_v4");
    const std::string j_vpn = render_explain_json(exp_vpn);
    EXPECT_NE(j_vpn.find("\"cmd\":\"explain\""), std::string::npos);
    EXPECT_NE(j_vpn.find("\"rule\":\"vpn_domains_v4\""), std::string::npos);

    const auto exp_ru = evaluate_policy_decision("203.0.113.10", engine, dns);
    EXPECT_TRUE(exp_ru.is_ip);
    EXPECT_EQ(exp_ru.direction, "direct");
    EXPECT_EQ(exp_ru.matched_rule, "ru_bypass_v4");

    AuditSnapshot snap;
    snap.tunnel_active = true;
    snap.ru_bypass_enabled = true;
    snap.ru_intervals_count = 1500;
    const std::string j_ok = render_audit_json(snap);
    EXPECT_NE(j_ok.find("\"cmd\":\"audit\""), std::string::npos);
    EXPECT_NE(j_ok.find("\"healthy\":true"), std::string::npos);

    snap.ru_intervals_count = 0;
    const std::string j_bad = render_audit_json(snap);
    EXPECT_NE(j_bad.find("\"healthy\":false"), std::string::npos);
}
}  // namespace
