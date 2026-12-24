#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <gtest/gtest.h>
#include "resolver/split_dns.hpp"

namespace {
using namespace awgcore::resolver;
struct VectorCase { std::string id, input, include_dot, include_plain; bool ok{false}; std::vector<std::string> upstreams, domains; };
std::string parse_json_str(const std::string& s, std::size_t& p) {
    while (p < s.size() && (s[p] == ' ' || s[p] == '\n' || s[p] == '\r' || s[p] == '\t')) ++p;
    EXPECT_LT(p, s.size()); EXPECT_EQ(s[p++], '"');
    std::string out;
    while (p < s.size() && s[p] != '"') {
        if (s[p] == '\\' && p + 1 < s.size()) { ++p; out.push_back(s[p] == 'n' ? '\n' : (s[p] == 'r' ? '\r' : (s[p] == 't' ? '\t' : s[p]))); }
        else out.push_back(s[p]);
        ++p;
    }
    EXPECT_LT(p, s.size()); if (p < s.size()) ++p;
    return out;
}
std::vector<std::string> parse_json_str_array(const std::string& s, std::size_t& p) {
    std::vector<std::string> out; p = s.find('[', p); EXPECT_NE(p, std::string::npos); ++p;
    while (p < s.size()) {
        while (p < s.size() && (s[p] == ' ' || s[p] == ',' || s[p] == '\n' || s[p] == '\r')) ++p;
        if (p < s.size() && s[p] == ']') { ++p; break; }
        out.push_back(parse_json_str(s, p));
    }
    return out;
}
std::vector<VectorCase> load_vectors(std::vector<std::string>& forbidden, std::vector<std::string>& def_ups) {
    std::ifstream in(AWG_SPLIT_DNS_VECTORS_PATH, std::ios::binary);
    EXPECT_TRUE(in.is_open());
    std::ostringstream ss; ss << in.rdbuf(); const std::string txt = ss.str();
    std::size_t p = txt.find("\"forbidden_zones\""); forbidden = parse_json_str_array(txt, p);
    p = txt.find("\"default_upstreams\"", p); def_ups = parse_json_str_array(txt, p);
    p = txt.find('[', txt.find("\"cases\"", p)) + 1;
    std::vector<VectorCase> out;
    while (p < txt.size()) {
        const std::size_t obj = txt.find('{', p), end_arr = txt.find(']', p);
        if (obj == std::string::npos || (end_arr != std::string::npos && end_arr < obj)) break;
        const std::size_t lim = txt.rfind('}', txt.find('\n', obj));
        const std::string row = txt.substr(obj, lim - obj + 1);
        auto fv = [&](const char* key) { auto k = row.find(std::string("\"") + key + "\":"); return k == std::string::npos ? std::string::npos : row.find(':', k) + 1; };
        VectorCase c; std::size_t kp = fv("id"); c.id = parse_json_str(row, kp);
        kp = fv("input"); c.input = parse_json_str(row, kp);
        kp = fv("ok"); while (kp < row.size() && row[kp] == ' ') ++kp;
        c.ok = row.compare(kp, 4, "true") == 0;
        if (c.ok) {
            kp = fv("upstreams"); c.upstreams = parse_json_str_array(row, kp);
            kp = fv("domains"); c.domains = parse_json_str_array(row, kp);
            kp = fv("include_dot"); c.include_dot = parse_json_str(row, kp);
            kp = fv("include_plain"); c.include_plain = parse_json_str(row, kp);
        }
        out.push_back(std::move(c)); p = lim + 1;
    }
    return out;
}
TEST(SplitDnsParity, MatchesReferenceVectorsAndStrictSingleUpstreams) {
    std::vector<std::string> forbidden, def_ups;
    const auto cases = load_vectors(forbidden, def_ups);
    ASSERT_GE(cases.size(), 40U); ASSERT_EQ(forbidden.size(), FORBIDDEN_SPLIT_ZONES.size());
    for (const auto& z : forbidden) EXPECT_TRUE(is_forbidden_split_zone(z)) << z;
    ASSERT_EQ(def_ups.size(), DEFAULT_SPLIT_UPSTREAMS.size());
    for (std::size_t i = 0; i < def_ups.size(); ++i) EXPECT_EQ(def_ups[i], DEFAULT_SPLIT_UPSTREAMS[i]);
    for (const auto& c : cases) {
        const auto res = parse_split_dns(c.input);
        EXPECT_EQ(res.ok, c.ok) << "case=" << c.id << " err=" << res.error;
        if (!c.ok) continue;
        std::vector<std::string> got_ups;
        for (const auto& u : res.config.upstreams) got_ups.push_back(u.to_unbound_addr());
        EXPECT_EQ(got_ups, c.upstreams) << "case=" << c.id;
        EXPECT_EQ(res.config.domains, c.domains) << "case=" << c.id;
        EXPECT_EQ(render_split_dns_include(res.config, true), c.include_dot) << "case=" << c.id;
        EXPECT_EQ(render_split_dns_include(res.config, false), c.include_plain) << "case=" << c.id;
    }
    EXPECT_FALSE(parse_split_dns("upstreams 77.88.8.8\nupstreams 1.1.1.1\ngosuslugi.ru\n").ok);
    EXPECT_FALSE(parse_split_dns(",\n").ok);
    EXPECT_FALSE(normalize_split_domain("bad\x80.com").has_value());
    EXPECT_FALSE(normalize_split_domain(std::string(254, 'a') + ".com").has_value());
    const auto rt = parse_split_dns("upstreams 77.88.8.8@853#common.dot.dns.yandex.net\ngosuslugi.ru\n");
    ASSERT_TRUE(rt.ok);
    const auto reparsed = parse_split_dns(render_split_dns_conf(rt.config));
    ASSERT_TRUE(reparsed.ok);
    EXPECT_EQ(reparsed.config.domains, rt.config.domains); EXPECT_EQ(reparsed.config.upstreams.size(), 1U);
}
}  // namespace
