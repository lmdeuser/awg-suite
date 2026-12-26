#include <gtest/gtest.h>
#include <sys/socket.h>
#include <chrono>
#include <filesystem>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>
#include "filter/https_proxy.hpp"

namespace {
using namespace awgcore::filter;

std::string make_temp_dir(const char* tag) {
    std::string tmpl = std::string("/var/tmp/awg-test-") + tag + "-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* p = ::mkdtemp(buf.data());
    return p ? std::string(p) : std::string();
}

TEST(HttpsMitmTest, ParsesAbpUrlAndCosmeticRulesWithXssSanitization) {
    CosmeticUrlFilter flt;
    const std::string rules =
        "! Comment\n"
        "||ads.example.com/banner^\n"
        "@@||ads.example.com/banner/allowed^\n"
        "##.global-ad\n"
        "news.example.com##.promo-box\n"
        "news.example.com#@#.global-ad\n"
        "bad.example.com##</style><script>alert(1)</script>\n"
        "bad.example.com##.x{background:url(javascript:alert(1))}\n";
    ASSERT_GE(flt.load_rules(rules), 5U);

    EXPECT_TRUE(flt.is_url_blocked("ads.example.com", "/banner/1.js"));
    EXPECT_FALSE(flt.is_url_blocked("ads.example.com", "/banner/allowed/ok.js"));
    EXPECT_FALSE(flt.is_url_blocked("news.example.com", "/article.html"));

    const std::string css_news = flt.cosmetic_css_for("news.example.com");
    EXPECT_NE(css_news.find(".promo-box"), std::string::npos);
    EXPECT_EQ(css_news.find(".global-ad"), std::string::npos);

    const std::string css_bad = flt.cosmetic_css_for("bad.example.com");
    EXPECT_EQ(css_bad.find("<script>"), std::string::npos);
    EXPECT_EQ(css_bad.find("javascript:"), std::string::npos);

    const std::string html = "<html><head><title>Hi</title></head><body><div class='promo-box'>ad</div></body></html>";
    const std::string patched = flt.inject_cosmetic_css(html, "news.example.com");
    EXPECT_NE(patched.find("<style data-awg-cosmetic=\"1\">"), std::string::npos);
    EXPECT_LT(patched.find("<style data-awg-cosmetic=\"1\">"), patched.find("</head>"));
}

TEST(HttpsMitmTest, SkipsScriptCommentAttrFakeHeadRejectsUnsafeSelectorsAndScopedAbpOptions) {
    CosmeticUrlFilter flt;
    const std::string rules =
        "||ads.example.com^/banner\n"
        "||scoped.example.com^$domain=other.org\n"
        "news.example.com##.promo-box\n"
        "news.example.com##a[title='+alert(1)//']\n"
        "news.example.com##a[title='unbalanced]\n";
    flt.load_rules(rules);

    EXPECT_TRUE(flt.is_url_blocked("ads.example.com", "/banner/x.js"));
    EXPECT_FALSE(flt.is_url_blocked("scoped.example.com", "/x.js"));
    const std::string css = flt.cosmetic_css_for("news.example.com");
    EXPECT_EQ(css.find("alert(1)"), std::string::npos);
    EXPECT_EQ(css.find("unbalanced"), std::string::npos);

    const std::string tricky =
        "<html><head><meta name=\"x\" content=\"</head>\"><!-- </head> -->"
        "<script>var s='</head>';</script></head><body>ok</body></html>";
    const std::string patched = flt.inject_cosmetic_css(tricky, "news.example.com");
    const std::size_t style_pos = patched.find("<style data-awg-cosmetic=\"1\">");
    const std::size_t script_end = patched.find("</script>");
    ASSERT_NE(style_pos, std::string::npos);
    ASSERT_NE(script_end, std::string::npos);
    EXPECT_GT(style_pos, script_end);

    // Non-HTML fragment without </head> or </body> is never corrupted.
    EXPECT_EQ(flt.inject_cosmetic_css("plain text fragment", "news.example.com"), "plain text fragment");
}

TEST(HttpsMitmTest, PeeksFragmentedMultiSegmentClientHelloSni) {
    int fds[2]{-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    // Minimal synthetic TLS ClientHello carrying SNI "pq.example.com".
    const std::string host = "pq.example.com";
    std::vector<unsigned char> ext;
    const std::uint16_t list_len = static_cast<std::uint16_t>(3U + host.size());
    const std::uint16_t sni_ext_len = static_cast<std::uint16_t>(2U + list_len);
    ext.insert(ext.end(), {0x00, 0x00, static_cast<unsigned char>(sni_ext_len >> 8), static_cast<unsigned char>(sni_ext_len & 0xFF),
                           static_cast<unsigned char>(list_len >> 8), static_cast<unsigned char>(list_len & 0xFF),
                           0x00, static_cast<unsigned char>(host.size() >> 8), static_cast<unsigned char>(host.size() & 0xFF)});
    ext.insert(ext.end(), host.begin(), host.end());

    std::vector<unsigned char> ch{0x03, 0x03};
    ch.insert(ch.end(), 32U, 0x11);
    ch.push_back(0x00);
    ch.insert(ch.end(), {0x00, 0x02, 0x13, 0x01});
    ch.insert(ch.end(), {0x01, 0x00});
    ch.push_back(static_cast<unsigned char>(ext.size() >> 8));
    ch.push_back(static_cast<unsigned char>(ext.size() & 0xFF));
    ch.insert(ch.end(), ext.begin(), ext.end());

    std::vector<unsigned char> rec{0x16, 0x03, 0x01, 0x00, 0x00, 0x01,
                                   static_cast<unsigned char>((ch.size() >> 16) & 0xFF),
                                   static_cast<unsigned char>((ch.size() >> 8) & 0xFF),
                                   static_cast<unsigned char>(ch.size() & 0xFF)};
    rec.insert(rec.end(), ch.begin(), ch.end());
    const std::size_t payload_len = rec.size() - 5U;
    rec[3] = static_cast<unsigned char>((payload_len >> 8) & 0xFF);
    rec[4] = static_cast<unsigned char>(payload_len & 0xFF);

    std::thread sender([&]() {
        (void)::send(fds[1], rec.data(), 24U, 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        (void)::send(fds[1], rec.data() + 24U, rec.size() - 24U, 0);
    });
    const std::string sni = peek_tls_client_hello_sni(fds[0], 1000);
    sender.join();
    ::close(fds[0]);
    ::close(fds[1]);
    EXPECT_EQ(sni, host);
}

TEST(HttpsMitmTest, LiveLoopbackMitmBlocksUrlInjectsCosmeticSplicesBankingAndFailsClosedBadCert) {
    const std::string dir = make_temp_dir("mitm");
    ASSERT_FALSE(dir.empty());
    const auto r = run_https_mitm_self_test(dir);
    std::filesystem::remove_all(dir);
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_TRUE(r.ca_generated_0600);
    EXPECT_TRUE(r.blocked_url_403);
    EXPECT_TRUE(r.cosmetic_injected);
    EXPECT_TRUE(r.banking_spliced_bypass);
    EXPECT_TRUE(r.bad_upstream_rejected);
    const std::string js = https_mitm_self_test_to_json(r);
    EXPECT_NE(js.find("\"ok\":true"), std::string::npos);
}

}  // namespace
