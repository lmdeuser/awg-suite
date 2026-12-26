#include <gtest/gtest.h>
#include <algorithm>
#include "policy/exceptions.hpp"

namespace {
using namespace awgcore::policy;

TEST(PolicyExceptionsTest, ParsesDirectionsDomainsAndStrictCidrs) {
    const auto r = parse_direct_exceptions(
        "# comment\n"
        "ozon.ru.\n"
        "direct 198.51.100.0/24\n"
        "vpn 198.51.100.128/25\n"
        "default example.com\n"
        "vpn Sub.Example.Org.\n");
    ASSERT_TRUE(r.ok) << r.error;
    ASSERT_EQ(r.entries.size(), 5U);
    EXPECT_EQ(r.entries[0].direction, "direct");
    EXPECT_EQ(r.entries[0].value, "ozon.ru");
    EXPECT_EQ(r.entries[0].kind, ExceptionKind::Domain);
    EXPECT_EQ(r.entries[1].kind, ExceptionKind::Cidr);
    EXPECT_EQ(r.entries[1].value, "198.51.100.0/24");
    EXPECT_EQ(r.entries[2].direction, "vpn");
    EXPECT_EQ(r.entries[4].value, "sub.example.org");
}

TEST(PolicyExceptionsTest, RejectsInvalidCidrsAndLines) {
    EXPECT_FALSE(parse_direct_exceptions("198.51.100.1/24\n").ok);  // non-strict host bits
    EXPECT_FALSE(parse_direct_exceptions("10.0.0.0/7\n").ok);        // < /8
    EXPECT_FALSE(parse_direct_exceptions("bogus example.com\n").ok);
    EXPECT_FALSE(parse_direct_exceptions("localhost\n").ok);
    EXPECT_EQ(normalize_host("1.1.1.1"), "1.1.1.1");
    EXPECT_EQ(normalize_domain("XN--P1AI", false), "xn--p1ai");
    EXPECT_EQ(normalize_domain("\xd0\xbf\xd1\x80\xd0\xb8\xd0\xbc\xd0\xb5\xd1\x80.\xd1\x80\xd1\x84"), "xn--e1afmkfd.xn--p1ai");
    EXPECT_EQ(normalize_domain("\xd0\x9f\xd0\xa0\xd0\x95\xd0\x97\xd0\x98\xd0\x94\xd0\x95\xd0\x9d\xd0\xa2.\xd0\xa0\xd0\xa4"), "xn--d1abbgf6aiiy.xn--p1ai");
    EXPECT_EQ(normalize_domain("b\xc3\xbc""cher.de"), "xn--bcher-kva.de");
}

TEST(PolicyExceptionsTest, MergesWithOrderedLastWinsCarving) {
    const std::vector<std::string> base = {"198.51.100.0/24"};
    const auto parsed = parse_direct_exceptions(
        "vpn 198.51.100.128/25\n"
        "direct example.com\n"
        "vpn example.com\n"
        "direct keep.ru\n"
        "default keep.ru\n");
    ASSERT_TRUE(parsed.ok);
    const auto merged = merge_ru_and_exceptions(base, parsed.entries);
    ASSERT_EQ(merged.ru_bypass_v4.size(), 1U);
    EXPECT_EQ(merged.ru_bypass_v4[0], "198.51.100.0/25");
    ASSERT_EQ(merged.vpn_override_v4.size(), 1U);
    EXPECT_EQ(merged.vpn_override_v4[0], "198.51.100.128/25");
    EXPECT_TRUE(merged.direct_domains.empty());
    ASSERT_EQ(merged.vpn_domains.size(), 1U);
    EXPECT_EQ(merged.vpn_domains[0], "example.com");
}
}  // namespace
