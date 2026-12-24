#include "awg/profile.hpp"
#include <array>
#include <cstdint>
#include "m2_vectors.hpp"
#include <gtest/gtest.h>
#include <string>

namespace {
using namespace awgcore::awg;

std::string test_key(std::uint8_t seed) {
    std::array<std::uint8_t, 32> raw{};
    for (std::size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<std::uint8_t>(seed + i * 3U);
    return encode_wg_key_base64(raw);
}

TEST(AwgProfileTest, BasicWireGuardAndNormalizedConf) {
    const std::string priv = test_key(1), pub = test_key(50);
    const std::string conf = "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n\n"
                             "[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0, ::/0\n"
                             "Endpoint = 198.51.100.10:51820\nPersistentKeepalive = 25\n";
    const auto parsed = parse_conf(conf);
    ASSERT_TRUE(parsed.ok) << parsed.error;
    EXPECT_EQ(parsed.value.interface.mtu, 1280U);
    EXPECT_EQ(parsed.value.detected_version(), ProtocolVersion::WireGuard10);
    ASSERT_EQ(parsed.value.peers.size(), 1U);
    EXPECT_EQ(parsed.value.peers[0].persistent_keepalive, Uint16Range::single(25U));

    const auto norm = to_router_normalized_conf(parsed.value);
    ASSERT_TRUE(norm.ok) << norm.error;
    EXPECT_NE(norm.value.find("Table = off"), std::string::npos);
    EXPECT_EQ(norm.value.find("DNS ="), std::string::npos);
    EXPECT_NE(norm.value.find("MTU = 1280"), std::string::npos);
}

TEST(AwgProfileTest, ReconciledCpsTagsAndOptionAStrictMode) {
    const auto full = parse_cps_tags("<b 0xdeadbeef><t><c><r 16><rc 8><rd 4><d><ds><dz 2>");
    ASSERT_TRUE(full.ok) << full.error;
    EXPECT_EQ(cps_decoded_byte_length(full.value), 4U + 4U + 4U + 16U + 8U + 4U + 0U + 0U + 2U);

    EXPECT_FALSE(parse_cps_tags("<r 0>").ok);
    EXPECT_FALSE(parse_cps_tags("<r 1001>").ok);
    EXPECT_FALSE(parse_cps_tags("<dz 0>").ok);
    EXPECT_FALSE(parse_cps_tags("<dz 1001>").ok);
    EXPECT_FALSE(parse_cps_tags("<d extra>").ok);
    EXPECT_FALSE(parse_cps_tags("<ds extra>").ok);
    EXPECT_FALSE(parse_cps_tags("<b 0xabc>").ok);
    EXPECT_FALSE(parse_cps_tags("<unknown 1>").ok);
    EXPECT_FALSE(parse_cps_tags("trailing<t>").ok);

    AwgInterface cap;
    cap.i1 = "<r 1000><r 1000><r 1000><r 1000>";
    cap.i2 = "<r 1000><r 1000><r 1000><r 1000>";
    cap.i3 = "<r 192>";
    EXPECT_TRUE(validate_cps_expressions(cap).ok);
    cap.i4 = "<r 1>";
    EXPECT_FALSE(validate_cps_expressions(cap).ok);
    EXPECT_FALSE(parse_cps_tags(std::string(32769U, ' ')).ok);

    const std::string priv = test_key(2), pub = test_key(60);
    const std::string conf_c = "[Interface]\nPrivateKey = " + priv +
        "\nI1 = <b 0x0102><c><d><ds><dz 2>\n\n[Peer]\nPublicKey = " + pub +
        "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.20:51820\n";
    const auto lax = parse_conf(conf_c, ParseOptions{.awg_go_cps_strict = false});
    EXPECT_TRUE(lax.ok) << lax.error;
    const auto strict = parse_conf(conf_c, ParseOptions{.awg_go_cps_strict = true});
    EXPECT_FALSE(strict.ok);
}

TEST(AwgProfileTest, Awg31HpkRepeatedSAndHazardGuards) {
    const std::string priv = test_key(3), hpk = test_key(4), pub = test_key(70);
    const std::string bad_hpk = "[Interface]\nPrivateKey = " + priv +
        "\nS1 = 12\nS2 = 12\nS3 = 11\nS4 = 12\nHeaderProtectionKey = " + hpk + "\n";
    EXPECT_FALSE(parse_conf(bad_hpk).ok);

    const std::string rep_hpk = "[Interface]\nPrivateKey = " + priv +
        "\nS1 = 29\nS1 = 11\nS2 = 12\nS3 = 12\nS4 = 12\nHeaderProtectionKey = " + hpk + "\n";
    EXPECT_FALSE(parse_conf(rep_hpk).ok);

    const std::string rep_hpk_front = "[Interface]\nPrivateKey = " + priv +
        "\nS1 = 5\nS1 = 20\nS2 = 12\nS3 = 12\nS4 = 12\nHeaderProtectionKey = " + hpk + "\n";
    EXPECT_FALSE(parse_conf(rep_hpk_front).ok);

    const std::string overlap = "[Interface]\nPrivateKey = " + priv + "\nH1 = 100-200\nH2 = 150-250\n";
    EXPECT_FALSE(parse_conf(overlap).ok);
    const std::string overlap_def = "[Interface]\nPrivateKey = " + priv + "\nH1 = 2\n";
    EXPECT_FALSE(parse_conf(overlap_def).ok);
    const std::string bad_jmin = "[Interface]\nPrivateKey = " + priv + "\nJmin = 80\nJmax = 40\n";
    EXPECT_FALSE(parse_conf(bad_jmin).ok);
    const std::string bad_mtu = "[Interface]\nPrivateKey = " + priv + "\nMTU = 575\n";
    EXPECT_FALSE(parse_conf(bad_mtu).ok);

    const std::string hazard = "[Interface]\nPrivateKey = " + priv +
        "\nS1 = 16\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1000-2000\nH2 = 3000\nH3 = 4000\nH4 = 5000\n"
        "RandomTrailers = on\n\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 192.0.2.5:51820\n";
    EXPECT_FALSE(parse_conf(hazard, ParseOptions{.reject_packet_loss_combo = true}).ok);
    const auto warned = parse_conf(hazard, ParseOptions{.reject_packet_loss_combo = false});
    ASSERT_TRUE(warned.ok) << warned.error;
    EXPECT_FALSE(warned.warnings.empty());
    EXPECT_TRUE(has_awg31_packet_loss_combo(warned.value));
}

TEST(AwgProfileTest, HookUtf8NulDigitsAndSizeGuards) {
    const std::string priv = test_key(5);
    for (const char* k : {"PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig"}) {
        EXPECT_FALSE(parse_conf("[Interface]\nPrivateKey = " + priv + "\n" + k + " = id\n").ok);
    }
    std::string with_nul = "[Interface]\nPrivateKey = " + priv + "\n";
    with_nul.push_back('\0');
    EXPECT_FALSE(is_valid_utf8(with_nul));
    EXPECT_FALSE(parse_conf(with_nul).ok);
    EXPECT_FALSE(is_valid_utf8("\xC0\xAF"));
    EXPECT_FALSE(is_valid_utf8("\xED\xA0\x80"));
    EXPECT_FALSE(parse_conf(std::string(1024U * 1024U + 1U, ' ')).ok);
    EXPECT_FALSE(parse_conf("[Interface]\nPrivateKey = " + priv + "\nJc = \xD9\xA1\n").ok);
    std::string bad_key = priv;
    bad_key[42] = 'B';
    EXPECT_FALSE(is_valid_wg_key_base64(bad_key));
}

TEST(AwgProfileTest, ParityVectorsFilePresentAndConsistent) {
    for (const auto& c : vectors::cps_tags) {
        SCOPED_TRACE(c.id);
        const auto tags = parse_cps_tags(c.input);
        EXPECT_EQ(tags.ok, c.ok);
        if (tags.ok) EXPECT_EQ(cps_decoded_byte_length(tags.value), static_cast<std::size_t>(c.expected));
    }
    for (const auto& c : vectors::conf_cases) {
        SCOPED_TRACE(c.id);
        const auto profile = parse_conf(c.input);
        EXPECT_EQ(profile.ok, c.ok) << profile.error;
        if (profile.ok && *c.expected) EXPECT_EQ(to_string(profile.value.detected_version()), c.expected);
    }
}

TEST(AwgProfileTest, ConvertsToDeviceUapi) {
    const auto parsed_u = parse_conf(
        "[Interface]\nPrivateKey = " + test_key(7) + "\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\n"
        "H1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nHeaderProtectionKey = " + test_key(8) +
        "\nI1 = <b 0xaa><d><ds><dz 2>\n[Peer]\nPublicKey = " + test_key(9) +
        "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.1:51820\n");
    ASSERT_TRUE(parsed_u.ok) << parsed_u.error;
    const auto uapi = to_awg_device_uapi(parsed_u.value);
    ASSERT_TRUE(uapi.ok) << uapi.error;
    EXPECT_EQ(uapi.value.private_key_hex.size(), 64U);
    EXPECT_EQ(uapi.value.header_protection_key_hex.size(), 64U);
}

}  // namespace
