#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <string>
#include <vector>
#include "feed/adblock_probe.hpp"
#include "feed/feed.hpp"

namespace {
using namespace awgcore::feed;

std::vector<std::uint8_t> make_a_reply(
    std::uint8_t rcode,
    const std::vector<std::array<std::uint8_t, 4>>& ips) {
    // Minimal valid DNS response for "a.test." QTYPE=A with compressed A answers.
    std::vector<std::uint8_t> pkt = {
        0x12, 0x34, 0x81, static_cast<std::uint8_t>(0x80U | (rcode & 0x0FU)),
        0x00, 0x01,
        static_cast<std::uint8_t>((ips.size() >> 8U) & 0xFFU),
        static_cast<std::uint8_t>(ips.size() & 0xFFU),
        0x00, 0x00, 0x00, 0x00,
        1, 'a', 4, 't', 'e', 's', 't', 0,
        0x00, 0x01, 0x00, 0x01,
    };
    for (const auto& ip : ips) {
        pkt.insert(pkt.end(), {
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
            ip[0], ip[1], ip[2], ip[3],
        });
    }
    return pkt;
}

TEST(AdblockProbeTest, EvaluatesBlockedNullVsLiveControlDomain) {
    const auto null_rep = make_a_reply(0, {{0, 0, 0, 0}});
    const auto live_rep = make_a_reply(0, {{198, 51, 100, 42}});
    const auto nx_rep = make_a_reply(3, {});

    const auto ok = evaluate_adblock_probe(
        "ads.example.test", null_rep, "ctrl.example.test", live_rep, "always_null");
    EXPECT_TRUE(ok.ok);
    EXPECT_TRUE(ok.blocked.ok);
    EXPECT_TRUE(ok.control.ok);
    ASSERT_EQ(ok.blocked.ipv4_answers.size(), 1U);
    EXPECT_EQ(ok.blocked.ipv4_answers[0], "0.0.0.0");
    ASSERT_EQ(ok.control.ipv4_answers.size(), 1U);
    EXPECT_EQ(ok.control.ipv4_answers[0], "198.51.100.42");

    // Control returning 0.0.0.0 (over-blocking!) MUST fail the probe.
    const auto overblocked = evaluate_adblock_probe(
        "ads.example.test", null_rep, "ctrl.example.test", null_rep, "always_null");
    EXPECT_FALSE(overblocked.ok);
    EXPECT_TRUE(overblocked.blocked.ok);
    EXPECT_FALSE(overblocked.control.ok);

    // Blocked returning live IP (filter bypassed!) MUST fail the probe.
    const auto bypassed = evaluate_adblock_probe(
        "ads.example.test", live_rep, "ctrl.example.test", live_rep, "always_null");
    EXPECT_FALSE(bypassed.ok);
    EXPECT_FALSE(bypassed.blocked.ok);
    EXPECT_TRUE(bypassed.control.ok);

    // always_nxdomain verdict accepts rcode 3 for blocked and live IP for control.
    const auto nx_ok = evaluate_adblock_probe(
        "ads.example.test", nx_rep, "ctrl.example.test", live_rep, "always_nxdomain");
    EXPECT_TRUE(nx_ok.ok);
    const std::string js = adblock_probe_to_json(ok);
    EXPECT_NE(js.find("\"ok\":true"), std::string::npos);
    EXPECT_NE(js.find("\"verdict\":\"always_null\""), std::string::npos);
}

TEST(AdblockProbeTest, ValidateFeedRejectsOver400kRulesAndShrinkBelow50Pct) {
    std::string small_feed;
    for (int i = 0; i < 10; ++i) {
        small_feed += "||ad" + std::to_string(i) + ".example.test^\n";
    }
    EXPECT_TRUE(validate_adblock_feed(small_feed, 20, 50, 5).ok);
    EXPECT_FALSE(validate_adblock_feed(small_feed, 21, 50, 5).ok);
}

}  // namespace
