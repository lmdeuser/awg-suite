#include "net/mss.hpp"
#include <array>
#include <cstdint>
#include <vector>
#include <gtest/gtest.h>

namespace {
using namespace awgcore::net;

std::uint16_t tcp_checksum_v4(const std::vector<std::uint8_t>& pkt) {
    const std::size_t ihl = (pkt[0] & 0x0FU) * 4U;
    const std::size_t tcp_len = pkt.size() - ihl;
    std::uint32_t sum = 0;
    for (std::size_t i = 12; i < 20; i += 2) sum += (std::uint32_t{pkt[i]} << 8) | pkt[i + 1];
    sum += 6U + static_cast<std::uint32_t>(tcp_len);
    for (std::size_t i = ihl; i + 1 < pkt.size(); i += 2) sum += (std::uint32_t{pkt[i]} << 8) | pkt[i + 1];
    if ((tcp_len & 1U) != 0U) sum += std::uint32_t{pkt.back()} << 8;
    while (sum >> 16U) sum = (sum & 0xFFFFU) + (sum >> 16U);
    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

std::vector<std::uint8_t> make_tcp_syn(std::uint8_t flags, std::uint16_t mss, bool leading_nop) {
    const std::size_t opt_len = leading_nop ? 8U : 4U;
    std::vector<std::uint8_t> pkt(20U + 20U + opt_len, 0U);
    pkt[0] = 0x45; pkt[2] = 0; pkt[3] = static_cast<std::uint8_t>(pkt.size());
    pkt[8] = 64; pkt[9] = 6;
    pkt[12] = 10; pkt[13] = 255; pkt[14] = 0; pkt[15] = 2;
    pkt[16] = 1; pkt[17] = 1; pkt[18] = 1; pkt[19] = 1;
    pkt[20] = 0x30; pkt[21] = 0x39; pkt[22] = 0x01; pkt[23] = 0xBB;
    pkt[32] = static_cast<std::uint8_t>(((20U + opt_len) / 4U) << 4U);
    pkt[33] = flags;
    pkt[34] = 0xFF; pkt[35] = 0xFF;
    std::size_t off = 40U;
    if (leading_nop) { pkt[off++] = 1; }
    pkt[off++] = 2; pkt[off++] = 4;
    pkt[off++] = static_cast<std::uint8_t>(mss >> 8U);
    pkt[off++] = static_cast<std::uint8_t>(mss & 0xFFU);
    const std::uint16_t csum = tcp_checksum_v4(pkt);
    pkt[36] = static_cast<std::uint8_t>(csum >> 8U);
    pkt[37] = static_cast<std::uint8_t>(csum & 0xFFU);
    return pkt;
}

TEST(MssClamperTest, ConstantsAndEffectiveClamp) {
    EXPECT_EQ(kDefaultTunMtu, 1280U);
    EXPECT_EQ(kDefaultMssClamp, 1240U);
    EXPECT_EQ(kTwoHopMssClamp, 1160U);
    EXPECT_EQ(effective_mss_clamp(1280U, 1240U, false), 1240U);
    EXPECT_EQ(effective_mss_clamp(1280U, 1400U, false), 1240U);
    EXPECT_EQ(effective_mss_clamp(1280U, 1240U, true), 1160U);
    EXPECT_EQ(effective_mss_clamp(1400U, 1100U, false), 1100U);
}

TEST(MssClamperTest, ClampsSynAndSynAckWithValidIncrementalChecksum) {
    MssClamper clamper;
    auto syn = make_tcp_syn(0x02U, 1460U, false);
    EXPECT_TRUE(clamper.clamp_tcp_syn_mss(syn, kDefaultMssClamp));
    EXPECT_EQ((std::uint16_t{syn[42]} << 8U) | syn[43], 1240U);
    EXPECT_EQ(tcp_checksum_v4(syn), 0U);
    EXPECT_FALSE(clamper.clamp_tcp_syn_mss(syn, kDefaultMssClamp));

    auto syn_ack_nop = make_tcp_syn(0x12U, 1460U, true);
    EXPECT_TRUE(clamper.clamp_tcp_syn_mss(syn_ack_nop, kDefaultMssClamp));
    EXPECT_EQ((std::uint16_t{syn_ack_nop[43]} << 8U) | syn_ack_nop[44], 1240U);
    EXPECT_EQ(tcp_checksum_v4(syn_ack_nop), 0U);

    auto ack_only = make_tcp_syn(0x10U, 1460U, false);
    EXPECT_FALSE(clamper.clamp_tcp_syn_mss(ack_only, kDefaultMssClamp));
    EXPECT_EQ((std::uint16_t{ack_only[42]} << 8U) | ack_only[43], 1460U);

    auto udp = make_tcp_syn(0x02U, 1460U, false);
    udp[9] = 17U;
    EXPECT_FALSE(clamper.clamp_tcp_syn_mss(udp, kDefaultMssClamp));

    auto frag = make_tcp_syn(0x02U, 1460U, false);
    frag[7] = 1U;
    EXPECT_FALSE(clamper.clamp_tcp_syn_mss(frag, kDefaultMssClamp));

    std::array<std::uint8_t, 12> short_pkt{};
    EXPECT_FALSE(clamper.clamp_tcp_syn_mss(short_pkt, kDefaultMssClamp));
    EXPECT_FALSE(clamper.clamp_tcp_syn_mss(syn, 0U));
}
}  // namespace
