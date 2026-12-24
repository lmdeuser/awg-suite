#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <gtest/gtest.h>
#include "resolver/doh_list.hpp"

namespace {
using namespace awgcore::resolver;
struct VectorCase { std::string id, input; bool ok{false}; std::vector<std::string> entries; };
constexpr std::uint32_t ipv4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) noexcept {
    return (std::uint32_t{a} << 24) | (std::uint32_t{b} << 16) | (std::uint32_t{c} << 8) | d;
}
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
std::vector<VectorCase> load_vectors(std::vector<std::string>& cf_cidrs) {
    std::ifstream in(AWG_DOH_VECTORS_PATH, std::ios::binary);
    EXPECT_TRUE(in.is_open());
    std::ostringstream ss; ss << in.rdbuf(); const std::string txt = ss.str();
    std::size_t p = txt.find("\"cloudflare_cidrs\""); cf_cidrs = parse_json_str_array(txt, p);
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
        if (c.ok) { kp = fv("entries"); c.entries = parse_json_str_array(row, kp); }
        out.push_back(std::move(c)); p = lim + 1;
    }
    return out;
}
TEST(DohListParity, MatchesReferenceVectorsAndDefaultTable) {
    std::vector<std::string> cf_cidrs;
    const auto cases = load_vectors(cf_cidrs);
    ASSERT_GE(cases.size(), 24U);
    ASSERT_EQ(cf_cidrs.size(), CLOUDFLARE_IPV4_NETWORKS.size());
    for (std::size_t i = 0; i < cf_cidrs.size(); ++i) EXPECT_EQ(cf_cidrs[i], CLOUDFLARE_IPV4_NETWORKS[i]);
    std::vector<std::string> homegw_expected;
    for (const auto& c : cases) {
        const auto res = parse_doh_endpoints(c.input);
        EXPECT_EQ(res.ok, c.ok) << "case=" << c.id << " err=" << res.error;
        if (!c.ok) continue;
        std::vector<std::string> got;
        for (const auto& e : res.set.entries()) got.push_back(e.canonical);
        EXPECT_EQ(got, c.entries) << "case=" << c.id;
        if (c.id == "homegw_full") homegw_expected = c.entries;
    }
    const auto def = parse_doh_endpoints(default_doh_endpoints_text());
    ASSERT_TRUE(def.ok) << def.error;
    ASSERT_EQ(def.set.size(), 34U);
    std::vector<std::string> def_canon;
    for (const auto& e : def.set.entries()) def_canon.push_back(e.canonical);
    EXPECT_EQ(def_canon, homegw_expected);
    EXPECT_TRUE(def.set.contains(ipv4(1, 1, 1, 1)));
    EXPECT_TRUE(def.set.contains(ipv4(45, 90, 28, 42)));
    EXPECT_TRUE(def.set.contains(ipv4(76, 76, 10, 255)));
    EXPECT_FALSE(def.set.contains(ipv4(104, 16, 248, 249)));
    EXPECT_FALSE(def.set.contains(ipv4(93, 184, 216, 34)));
    DohEndpointSet manual;
    manual.add({ipv4(8, 0, 0, 0), 0xFF000000U, 8, "8.0.0.0/8"});
    manual.add({ipv4(8, 0, 0, 0), 0xFF000000U, 8, "8.0.0.0/8"});
    EXPECT_EQ(manual.size(), 1U);
    EXPECT_TRUE(manual.contains(ipv4(8, 8, 8, 8)));
    EXPECT_FALSE(manual.contains(ipv4(9, 9, 9, 9)));
}
}  // namespace
