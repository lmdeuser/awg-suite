#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include "feed/feed.hpp"
#include "filter/filter.hpp"

namespace {
using awgcore::filter::DnsFilterEngine;
using awgcore::filter::FilterAction;

std::uint16_t read_u16(const std::vector<std::uint8_t>& b, std::size_t off) {
    return static_cast<std::uint16_t>((std::uint16_t{b[off]} << 8) | b[off + 1]);
}

std::uint32_t read_u32(const std::vector<std::uint8_t>& b, std::size_t off) {
    return (std::uint32_t{b[off]} << 24) | (std::uint32_t{b[off + 1]} << 16) |
           (std::uint32_t{b[off + 2]} << 8) | b[off + 3];
}

void push_qname(std::vector<std::uint8_t>& out, std::string_view name) {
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

void push_u16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

void push_u32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    push_u16(out, static_cast<std::uint16_t>(v >> 16));
    push_u16(out, static_cast<std::uint16_t>(v & 0xFFFFU));
}

std::vector<std::uint8_t> make_dns_query(std::uint16_t id, std::string_view qname, std::uint16_t qtype) {
    std::vector<std::uint8_t> p;
    push_u16(p, id);
    push_u16(p, 0x0100U);  // RD=1
    push_u16(p, 1);        // QDCOUNT=1
    push_u16(p, 0); push_u16(p, 0); push_u16(p, 0);
    push_qname(p, qname);
    push_u16(p, qtype);
    push_u16(p, 1);        // IN
    return p;
}

std::vector<std::uint8_t> make_dns_cname_reply(std::uint16_t id, std::string_view qname,
                                               std::string_view cname, std::array<std::uint8_t, 4> ip) {
    std::vector<std::uint8_t> p;
    push_u16(p, id);
    push_u16(p, 0x8180U);  // QR=1, RD=1, RA=1
    push_u16(p, 1);        // QDCOUNT=1
    push_u16(p, 2);        // ANCOUNT=2
    push_u16(p, 0); push_u16(p, 0);
    push_qname(p, qname);
    push_u16(p, 1); push_u16(p, 1);
    push_qname(p, qname);
    push_u16(p, 5); push_u16(p, 1); push_u32(p, 60);
    std::vector<std::uint8_t> cwire;
    push_qname(cwire, cname);
    push_u16(p, static_cast<std::uint16_t>(cwire.size()));
    p.insert(p.end(), cwire.begin(), cwire.end());
    push_qname(p, cname);
    push_u16(p, 1); push_u16(p, 1); push_u32(p, 60); push_u16(p, 4);
    p.insert(p.end(), ip.begin(), ip.end());
    return p;
}

std::string read_text_file(const char* path) {
    std::ifstream ifs(path);
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

TEST(DnsFilterTest, AdblockSyntaxAndModifiers) {
    DnsFilterEngine engine;
    const std::string rules =
        "||ads.example.com^\n"
        "@@||ok.ads.example.com^\n"
        "@@||important.example.com^\n"
        "||important.example.com^$important\n"
        "||v6only.example.com^$dnstype=AAAA\n"
        "||mixed.example.com^$denyallow=good.mixed.example.com\n";
    ASSERT_TRUE(engine.load_rules(rules));
    EXPECT_TRUE(engine.evaluate_query("sub.ads.example.com", 1).is_blocked());
    EXPECT_EQ(engine.evaluate_query("ok.ads.example.com", 1).action, FilterAction::Allow);
    EXPECT_TRUE(engine.evaluate_query("important.example.com", 1).is_blocked());
    EXPECT_EQ(engine.evaluate_query("v6only.example.com", 1).action, FilterAction::Allow);
    EXPECT_TRUE(engine.evaluate_query("v6only.example.com", 28).is_blocked());
    EXPECT_TRUE(engine.evaluate_query("bad.mixed.example.com", 1).is_blocked());
    EXPECT_EQ(engine.evaluate_query("good.mixed.example.com", 1).action, FilterAction::Allow);
}

TEST(DnsFilterTest, DnsRewriteRulesAndReplySynthesis) {
    DnsFilterEngine engine;
    const std::string rules =
        "||rw-ip.example.com^$dnsrewrite=203.0.113.9\n"
        "||rw-refuse.example.com^$dnsrewrite=REFUSED\n"
        "||rw-cname.example.com^$dnsrewrite=NOERROR;CNAME;alias.example.net\n";
    ASSERT_TRUE(engine.load_rules(rules));

    const auto d_ip = engine.evaluate_query("rw-ip.example.com", 1);
    ASSERT_TRUE(d_ip.is_rewritten());
    EXPECT_EQ(d_ip.rcode, 0U);
    ASSERT_EQ(d_ip.rewrite_rrs.size(), 1U);
    EXPECT_EQ(d_ip.rewrite_rrs[0].rrtype, 1U);
    EXPECT_EQ(d_ip.rewrite_rrs[0].value, "203.0.113.9");
    const auto q = make_dns_query(0x4242U, "rw-ip.example.com", 1);
    const auto reply = DnsFilterEngine::build_rewrite_reply(q, d_ip);
    ASSERT_GE(reply.size(), 16U);
    EXPECT_EQ(read_u16(reply, 0), 0x4242U);
    EXPECT_EQ(reply[3] & 0x0FU, 0U);
    EXPECT_EQ(read_u16(reply, 6), 1U);
    EXPECT_EQ(reply[reply.size() - 4], 203U);
    EXPECT_EQ(reply[reply.size() - 1], 9U);

    const auto d_ref = engine.evaluate_query("rw-refuse.example.com", 1);
    ASSERT_TRUE(d_ref.is_rewritten());
    EXPECT_EQ(d_ref.rcode, 5U);
    const auto ref_reply = DnsFilterEngine::build_rewrite_reply(
        make_dns_query(0x1111U, "rw-refuse.example.com", 1), d_ref);
    ASSERT_GE(ref_reply.size(), 12U);
    EXPECT_EQ(ref_reply[3] & 0x0FU, 5U);
    EXPECT_EQ(read_u16(ref_reply, 6), 0U);

    const auto d_cname = engine.evaluate_query("rw-cname.example.com", 1);
    ASSERT_TRUE(d_cname.is_rewritten());
    ASSERT_TRUE(d_cname.rewrite_cname.has_value());
    EXPECT_EQ(*d_cname.rewrite_cname, "alias.example.net");
}

TEST(DnsFilterTest, BundledDefaultRulesHomeGw) {
    const std::string text = read_text_file(AWG_ADBLOCK_DEFAULT_PATH);
    const auto val = awgcore::feed::validate_adblock_feed(text);
    ASSERT_TRUE(val.ok) << val.error;
    EXPECT_GE(val.valid_rules, 40U);
    EXPECT_GE(val.allow_rules, 1U);

    DnsFilterEngine engine;
    ASSERT_TRUE(engine.load_rules(text));
    EXPECT_TRUE(engine.evaluate_query("ads.vk.com", 1).is_blocked());
    EXPECT_TRUE(engine.evaluate_query("tracker.my.com", 1).is_blocked());
    EXPECT_TRUE(engine.evaluate_query("ads.rustore.ru", 1).is_blocked());
    EXPECT_TRUE(engine.evaluate_query("metrics.doubleclick.net", 1).is_blocked());
    // Ad host rule must cover every TLD of the search engine ad server.
    EXPECT_TRUE(engine.evaluate_query("yabs.yandex.com", 1).is_blocked());
    EXPECT_TRUE(engine.evaluate_query("yabs.yandex.by", 1).is_blocked());
    EXPECT_TRUE(engine.evaluate_query("yabs.yandex." "ru", 1).is_blocked());
    EXPECT_FALSE(engine.evaluate_query("notyabs.yandex.com", 1).is_blocked());
    EXPECT_FALSE(engine.evaluate_query("gator.volces.com", 1).is_blocked());
    EXPECT_FALSE(engine.evaluate_query("api.rustore.ru", 1).is_blocked());
    EXPECT_FALSE(engine.evaluate_query("backapi.rustore.ru", 1).is_blocked());

    engine.set_enabled(false);
    EXPECT_FALSE(engine.enabled());
    EXPECT_FALSE(engine.evaluate_query("ads.vk.com", 1).is_blocked());
    engine.set_enabled(true);
    EXPECT_TRUE(engine.evaluate_query("ads.vk.com", 1).is_blocked());

    EXPECT_EQ(DnsFilterEngine::make_user_rule("Ads.Example.COM.", true), "||ads.example.com^");
    EXPECT_EQ(DnsFilterEngine::make_user_rule("Ads.Example.COM.", false), "@@||ads.example.com^");
}

TEST(DnsFilterTest, BlocksHttpsAndSvcbQueriesForHostsAndAdblockRules) {
    DnsFilterEngine engine;
    const std::string rules =
        "||yabs.yandex.net^\n"
        "0.0.0.0 banners.adfox.ru\n"
        "||dns.google^\n";
    ASSERT_TRUE(engine.load_rules(rules));
    for (std::uint16_t qt : {std::uint16_t{1}, std::uint16_t{28}, std::uint16_t{64}, std::uint16_t{65}}) {
        EXPECT_TRUE(engine.evaluate_query("yabs.yandex.net", qt).is_blocked()) << "qt=" << qt;
        EXPECT_TRUE(engine.evaluate_query("banners.adfox.ru", qt).is_blocked()) << "qt=" << qt;
        EXPECT_TRUE(engine.evaluate_query("dns.google", qt).is_blocked()) << "qt=" << qt;
    }
}

TEST(DnsFilterTest, CnameUncloakingAndBlockReply) {
    const std::string text = read_text_file(AWG_ADBLOCK_DEFAULT_PATH);
    DnsFilterEngine engine;
    ASSERT_TRUE(engine.load_rules(text));

    const auto wire = make_dns_cname_reply(0x2233U, "track.firstparty.com", "ad.doubleclick.net", {1, 2, 3, 4});
    const auto cnames = DnsFilterEngine::extract_response_cnames(wire);
    ASSERT_EQ(cnames.size(), 1U);
    EXPECT_EQ(cnames[0], "ad.doubleclick.net");
    EXPECT_TRUE(engine.evaluate_cname_chain(cnames, 1).is_blocked());

    const auto rep_a = DnsFilterEngine::build_block_reply(make_dns_query(0x5555U, "ads.vk.com", 1), 60U);
    ASSERT_GE(rep_a.size(), 28U);
    EXPECT_EQ(read_u16(rep_a, 0), 0x5555U);
    EXPECT_EQ(read_u16(rep_a, 6), 1U);
    EXPECT_EQ(read_u32(rep_a, rep_a.size() - 10), 60U);
    EXPECT_EQ(read_u32(rep_a, rep_a.size() - 4), 0U);

    const auto rep_aaaa = DnsFilterEngine::build_block_reply(make_dns_query(0x6666U, "ads.vk.com", 28), 60U);
    ASSERT_GE(rep_aaaa.size(), 40U);
    EXPECT_EQ(read_u16(rep_aaaa, 6), 1U);
    EXPECT_EQ(read_u32(rep_aaaa, rep_aaaa.size() - 22), 60U);
    for (std::size_t i = rep_aaaa.size() - 16; i < rep_aaaa.size(); ++i) EXPECT_EQ(rep_aaaa[i], 0U);

    const auto rep_txt = DnsFilterEngine::build_block_reply(make_dns_query(0x7777U, "ads.vk.com", 16), 60U);
    ASSERT_GE(rep_txt.size(), 12U);
    EXPECT_EQ(rep_txt[3] & 0x0FU, 0U);
    EXPECT_EQ(read_u16(rep_txt, 6), 0U);
}

TEST(DnsFilterTest, RingBufferRolloverHistogramAndJson) {
    DnsFilterEngine engine;
    ASSERT_TRUE(engine.load_rules("||ad.example^\n"));
    const auto blocked = engine.evaluate_query("ad.example", 1);
    const auto allowed = engine.evaluate_query("ok.example", 1);

    for (int i = 0; i < 520; ++i) {
        const std::string qname = (i == 519) ? "a\"b\\c.example" : ("h" + std::to_string(i) + ".example");
        engine.record_query(qname, 1, (i % 2 == 0) ? blocked : allowed, 42U, 1000 + i, 14);
    }
    const auto st = engine.stats();
    EXPECT_EQ(st.total_queries, 520U);
    EXPECT_EQ(st.blocked_today, 260U);
    EXPECT_EQ(st.allowed_today, 260U);
    EXPECT_EQ(st.hourly_blocked[14], 260U);
    EXPECT_NE(engine.stats_json().find("\"hourly_blocked\":[0,"), std::string::npos);

    const std::string log_json = engine.recent_log_json(600);
    EXPECT_NE(log_json.find("a\\\"b\\\\c.example"), std::string::npos);
    EXPECT_EQ(log_json.find("\"h0.example\""), std::string::npos);
    EXPECT_NE(log_json.find("\"h8.example\""), std::string::npos);

    engine.clear_volatile_stats();
    EXPECT_EQ(engine.stats().total_queries, 0U);
    EXPECT_EQ(engine.stats().loaded_rules, 1U);
    EXPECT_EQ(engine.recent_log_json(), "[]");
}

TEST(DnsFilterTest, FeedShrinkAndValidationGuards) {
    using awgcore::feed::validate_adblock_feed;
    EXPECT_FALSE(validate_adblock_feed("").ok);
    std::string oversized(8U * 1024U * 1024U + 1U, 'a');
    EXPECT_FALSE(validate_adblock_feed(oversized).ok);

    const std::string small = "! comment\n# comment\n\n||a.com^\n||b.com^\n";
    EXPECT_FALSE(validate_adblock_feed(small, 0, 50, 5).ok);

    std::string fifty;
    for (int i = 0; i < 49; ++i) fifty += "||d" + std::to_string(i) + ".example^\n";
    const auto shrunk = validate_adblock_feed(fifty, 100, 50, 5);
    EXPECT_FALSE(shrunk.ok);
    EXPECT_EQ(shrunk.ratio_pct, 49);

    fifty += "@@||allow.example^\n";
    const auto ok_val = validate_adblock_feed(fifty, 100, 50, 5);
    EXPECT_TRUE(ok_val.ok);
    EXPECT_EQ(ok_val.valid_rules, 50U);
    EXPECT_EQ(ok_val.allow_rules, 1U);
    EXPECT_EQ(ok_val.ratio_pct, 50);
}

TEST(DnsFilterTest, DualStackHostsRewriteReturnsBothFamilies) {
    DnsFilterEngine engine;
    ASSERT_TRUE(engine.load_rules("203.0.113.10 dual.example.local\n2001:db8::10 dual.example.local\n"));
    const auto da = engine.evaluate_query("dual.example.local", 1);
    const auto daaaa = engine.evaluate_query("dual.example.local", 28);
    ASSERT_EQ(da.rewrite_rrs.size(), 1U);
    EXPECT_EQ(da.rewrite_rrs[0].value, "203.0.113.10");
    ASSERT_EQ(daaaa.rewrite_rrs.size(), 1U);
    EXPECT_EQ(daaaa.rewrite_rrs[0].value, "2001:db8::10");
}
}  // namespace
