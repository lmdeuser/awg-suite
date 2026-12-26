#include <gtest/gtest.h>
#include <cstdint>
#include <filesystem>
#include <string>
#include <unistd.h>
#include "feed/ru_feed.hpp"

namespace {
using namespace awgcore::feed;

struct TempDir {
    std::filesystem::path dir{
        std::filesystem::path("/var/tmp") / ("awg-suite-rufeed-" + std::to_string(::getpid()))};
    TempDir() { std::filesystem::create_directories(dir); }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

std::string build_zone(std::size_t count, std::uint32_t base_first_octet = 45, std::size_t stride = 2) {
    std::string out = "# synthetic valid public /24 zone\n";
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t idx = i * stride;
        const std::uint32_t b = static_cast<std::uint32_t>((idx >> 8U) & 0xFFU);
        const std::uint32_t c = static_cast<std::uint32_t>(idx & 0xFFU);
        out += std::to_string(base_first_octet) + "." + std::to_string(b) + "." + std::to_string(c) + ".0/24\n";
    }
    return out;
}

TEST(RuFeedTest, ValidatesAllowlistedHttpsUrlsOnly) {
    EXPECT_TRUE(validate_ru_feed_url("https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone").ok);
    EXPECT_TRUE(validate_ru_feed_url("https://ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone").ok);
    EXPECT_TRUE(validate_ru_feed_url("https://www.ipdeny.com:443/zone").ok);

    EXPECT_FALSE(validate_ru_feed_url("http://www.ipdeny.com/zone").ok);
    EXPECT_FALSE(validate_ru_feed_url("https://evil.example.com/zone").ok);
    EXPECT_FALSE(validate_ru_feed_url("https://user@www.ipdeny.com/zone").ok);
    EXPECT_FALSE(validate_ru_feed_url("https://www.ipdeny.com:8443/zone").ok);
    EXPECT_FALSE(validate_ru_feed_url("https://www.ipdeny.com/zone with space").ok);
    EXPECT_FALSE(validate_ru_feed_url("https://www.ipdeny.com/zone\n").ok);
}

TEST(RuFeedTest, EnforcesStrictCidrPrefixLengthAndMinimumCount) {
    const std::string valid_1000 = build_zone(1000);
    const auto ok = parse_and_validate_ru_prefixes(valid_1000);
    ASSERT_TRUE(ok.ok) << ok.error;
    EXPECT_EQ(ok.cidrs.size(), 1000U);

    // Below 1000 rejected.
    EXPECT_FALSE(parse_and_validate_ru_prefixes(build_zone(999)).ok);

    // Single invalid line or non-canonical host bits rejected.
    EXPECT_FALSE(parse_and_validate_ru_prefixes(valid_1000 + "46.1.2.3/24\n").ok);
    EXPECT_FALSE(parse_and_validate_ru_prefixes(valid_1000 + "46.0.0.0/7\n").ok);
    EXPECT_FALSE(parse_and_validate_ru_prefixes(valid_1000 + "10.0.0.0/8\n").ok);
    EXPECT_FALSE(parse_and_validate_ru_prefixes(valid_1000 + "192.168.1.0/24\n").ok);
    EXPECT_FALSE(parse_and_validate_ru_prefixes(valid_1000 + "not-a-cidr\n").ok);
    EXPECT_FALSE(parse_and_validate_ru_prefixes("").ok);
}

TEST(RuFeedTest, EnforcesMergedCountGateAtomicPublishAndExpectedShaRollback) {
    TempDir td;
    const std::string zone_v1 = build_zone(1005, 45);
    const std::string zone_v2 = build_zone(1010, 46);

    // First publish succeeds and records SHA-256.
    const auto p1 = publish_ru_prefixes(zone_v1, "", td.dir.string());
    ASSERT_TRUE(p1.ok) << p1.error;
    EXPECT_EQ(p1.base_count, 1005U);
    EXPECT_EQ(p1.merged_count, 1005U);
    EXPECT_EQ(p1.new_sha256.size(), 64U);
    EXPECT_FALSE(p1.packed_merged_intervals.empty());

    // Adjacent /24 prefixes that coalesce below 1000 intervals MUST fail closed.
    const auto adjacent_fail = publish_ru_prefixes(build_zone(1005, 45, 1), "", td.dir.string());
    EXPECT_FALSE(adjacent_fail.ok);

    // Invalid prefix length (< /8) or private range in direct-exceptions MUST fail closed.
    EXPECT_FALSE(publish_ru_prefixes(zone_v1, "direct 45.0.0.0/7\n", td.dir.string()).ok);
    EXPECT_FALSE(publish_ru_prefixes(zone_v1, "direct 10.0.0.0/8\n", td.dir.string()).ok);
    EXPECT_FALSE(publish_ru_prefixes(zone_v1, "bogus 45.0.0.0/24\n", td.dir.string()).ok);

    // Carving out 45.0.0.0/16 collapses merged count below 1000 -> MUST fail closed and leave v1 untouched.
    const auto carved_fail = publish_ru_prefixes(zone_v1, "vpn 45.0.0.0/16\n", td.dir.string());
    EXPECT_FALSE(carved_fail.ok);

    // Second publish succeeds (domain entries ignored safely) and rotates v1 into .bak.
    const auto p2 = publish_ru_prefixes(zone_v2, "vpn example.com\nvpn 46.0.0.0/24\n", td.dir.string());
    ASSERT_TRUE(p2.ok) << p2.error;
    EXPECT_EQ(p2.base_count, 1010U);
    EXPECT_EQ(p2.merged_count, 1009U);
    EXPECT_EQ(p2.vpn_override_count, 1U);
    EXPECT_EQ(p2.old_sha256, p1.new_sha256);
    EXPECT_NE(p2.new_sha256, p1.new_sha256);

    // Rollback with mismatched expected_sha256 MUST fail closed.
    const auto rb_wrong = rollback_ru_table(td.dir.string(), std::string(64, '0'));
    EXPECT_FALSE(rb_wrong.ok);

    // Rollback with matching expected_sha256 restores v1 and preserves direct-exceptions vpn carve-outs.
    const auto rb_ok = rollback_ru_table(td.dir.string(), p2.new_sha256, "vpn 45.0.0.0/24\n");
    ASSERT_TRUE(rb_ok.ok) << rb_ok.error;
    EXPECT_EQ(rb_ok.previous_sha256, p2.new_sha256);
    EXPECT_EQ(rb_ok.restored_sha256, p1.new_sha256);
    EXPECT_EQ(rb_ok.packed_intervals.size(), 1004U * 8U);
}

}  // namespace
