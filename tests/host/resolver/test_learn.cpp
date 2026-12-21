#include <array>
#include <cstdint>
#include <vector>
#include <gtest/gtest.h>
#include <rapidcheck.h>
#include <rapidcheck/gtest.h>
#include "resolver/learn.hpp"

namespace {
using namespace awgcore::resolver;
constexpr std::uint32_t ipv4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
    return (std::uint32_t{a} << 24) | (std::uint32_t{b} << 16) | (std::uint32_t{c} << 8) | d;
}
std::vector<std::uint8_t> make_reply(std::uint32_t ta, std::array<std::uint8_t, 4> a, bool v6 = false, std::uint32_t t6 = 3600) {
    std::vector<std::uint8_t> p = {
        0xAB,0xCD,0x81,0x80, 0,1, 0,std::uint8_t(v6?2:1), 0,0, 0,0, 4,'t','e','s','t',2,'r','u',0, 0,1, 0,1,
        0xC0,0x0C, 0,1, 0,1, std::uint8_t(ta>>24),std::uint8_t(ta>>16),std::uint8_t(ta>>8),std::uint8_t(ta), 0,4, a[0],a[1],a[2],a[3]};
    if (v6) p.insert(p.end(), {0xC0,0x0C, 0,28, 0,1, std::uint8_t(t6>>24),std::uint8_t(t6>>16),std::uint8_t(t6>>8),std::uint8_t(t6),
                               0,16, 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1});
    return p;
}
struct Sink final : ILearnSink {
    bool ok{true}; LearnDirection dir{LearnDirection::None}; std::uint32_t ttl{0}; std::vector<IpAddr> ips;
    bool on_learned(LearnDirection d, std::uint32_t t, std::span<const IpAddr> xs) noexcept override {
        dir = d; ttl = t; ips.assign(xs.begin(), xs.end()); return ok;
    }
};
TEST(LearnWire, MalformedLoopingAndClamping) {
    for (const auto& bad : std::vector<std::vector<std::uint8_t>>{
             {}, {1,2}, {0,1,0x81,0x80,0,1,0,1,0,0,0,0,0xC0,0x0C},
             {0,1,0x81,0x80,0,1,0,0,0,0,0,0,0x40,'a',0,0,1,0,1}, {0,1,0x81,0x80,0,2,0,0,0,0,0,0,0,0,1,0,1}})
        EXPECT_TRUE(extract_ips_from_wire(bad, DEFAULT_TTL).ips.empty());
    std::vector<std::uint8_t> chain(64, 0); chain[5] = 1;
    for (std::size_t i = 0; i < 18; ++i) { chain[12+i*2] = 0xC0; chain[13+i*2] = std::uint8_t(14+i*2); }
    EXPECT_TRUE(extract_ips_from_wire(chain, DEFAULT_TTL).ips.empty());
    EXPECT_EQ(extract_ips_from_wire(make_reply(5, {93,184,216,34}), DEFAULT_TTL).ttl, MIN_RELATIVE_TTL);
    const auto hi = extract_ips_from_wire(make_reply(999999, {93,184,216,34}, true, 5000), DEFAULT_TTL);
    EXPECT_EQ(hi.ips.size(), 2U); EXPECT_EQ(hi.ttl, 5000U);
}
RC_GTEST_PROP(LearnWireProp, ArbitraryBytesAndRuPred, (std::vector<std::uint8_t> wire, std::uint32_t addr)) {
    const auto res = extract_ips_from_wire(wire, DEFAULT_TTL);
    RC_ASSERT(res.ttl >= MIN_RELATIVE_TTL && res.ttl <= MAX_RELATIVE_TTL);
    if ((addr & 0xFF000000U) == 0x0A000000U || (addr & 0xFFF80000U) == 0x68100000U) RC_ASSERT(!is_public_ru_tld_ipv4(addr));
}
TEST(LearnFilters, RoutableAndCloudflare15Cidrs) {
    for (const auto& ip : {IpAddr::from_v4(0), IpAddr::from_v4(ipv4(127,0,0,1)), IpAddr::from_v4(ipv4(169,254,1,1)),
                           IpAddr::from_v4(ipv4(224,0,0,1)), IpAddr::from_v4(0xFFFFFFFFU), IpAddr::from_v6({}),
                           IpAddr::from_v6({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}), IpAddr::from_v6({0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1}), IpAddr::from_v6({0xff,2,0,0,0,0,0,0,0,0,0,0,0,0,0,1})})
        EXPECT_FALSE(is_routable_domain_ip(ip));
    for (const auto& ip : {IpAddr::from_v4(ipv4(10,0,0,1)), IpAddr::from_v4(ipv4(172,16,0,1)), IpAddr::from_v4(ipv4(192,168,1,1))})
        EXPECT_TRUE(is_routable_domain_ip(ip));
    for (const std::uint32_t cf : {ipv4(173,245,48,1), ipv4(103,21,244,1), ipv4(103,22,200,1), ipv4(103,31,4,1), ipv4(141,101,64,1),
             ipv4(108,162,192,1), ipv4(190,93,240,1), ipv4(188,114,96,1), ipv4(197,234,240,1), ipv4(198,41,128,1),
             ipv4(162,158,0,1), ipv4(104,16,248,249), ipv4(104,24,0,1), ipv4(172,64,0,1), ipv4(131,0,72,1)})
        EXPECT_FALSE(is_public_ru_tld_ipv4(cf));
    EXPECT_TRUE(is_public_ru_tld_ipv4(ipv4(77,88,8,8)));
    const std::array<Ipv4Interval, 1> cov{{{ipv4(77,88,8,0), ipv4(77,88,8,255)}}};
    EXPECT_FALSE(is_public_ru_tld_ipv4(ipv4(77,88,8,8), cov));
    EXPECT_FALSE(is_public_ru_tld_ipv4(ipv4(77,88,8,8), [](std::uint32_t x) { return x == ipv4(77,88,8,8); }));
}
TEST(LearnEngine, TriePrecedenceAndKillSwitchServfail) {
    SuffixTrie trie;
    EXPECT_EQ(trie.match("WWW.MAIL.RU."), LearnDirection::RuTld); EXPECT_EQ(trie.match("a.su"), LearnDirection::RuTld);
    EXPECT_EQ(trie.match("xn--80aswg.xn--p1ai"), LearnDirection::RuTld); EXPECT_EQ(trie.match("example.com"), LearnDirection::None);
    EXPECT_TRUE(trie.insert("ex.ru", LearnDirection::Direct) && trie.insert("ex.ru", LearnDirection::Vpn));
    EXPECT_EQ(trie.match("a.ex.ru"), LearnDirection::Vpn);
    EXPECT_TRUE(trie.insert("sub.ex.ru", LearnDirection::Direct));
    EXPECT_EQ(trie.match("sub.ex.ru"), LearnDirection::Direct); EXPECT_LE(trie.node_count(), SuffixTrie::kMaxNodes);
    LearnEngine eng(trie); Sink sink;
    auto wire = make_reply(3600, {77,88,8,8}, true, 3600);
    EXPECT_EQ(eng.on_wire_reply("test.ru.", wire, true, sink), wire.size());
    EXPECT_EQ(sink.dir, LearnDirection::RuTld); EXPECT_EQ(sink.ttl, MAX_RU_TLD_TTL); EXPECT_EQ(sink.ips.size(), 1U);
    auto v_wire = make_reply(3600, {10,0,0,1}, true, 3600);
    EXPECT_EQ(eng.on_wire_reply("a.ex.ru", v_wire, true, sink), v_wire.size());
    EXPECT_EQ(sink.dir, LearnDirection::Vpn); EXPECT_EQ(sink.ips.size(), 2U);
    sink.ok = false;
    EXPECT_EQ(eng.on_wire_reply("test.ru.", wire, false, sink), wire.size()); EXPECT_EQ(wire[3] & 0x0F, 0);
    EXPECT_EQ(eng.on_wire_reply("test.ru.", wire, true, sink), 25U);
    EXPECT_EQ(wire[3] & 0x0F, 2); EXPECT_EQ(wire[6]|wire[7]|wire[8]|wire[9]|wire[10]|wire[11], 0);
}
}  // namespace
