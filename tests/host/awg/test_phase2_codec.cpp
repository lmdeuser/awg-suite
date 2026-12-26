#include <gtest/gtest.h>
#include <string>
#include "awg/phase2_codec.hpp"

namespace {
using namespace awgcore::awg;

TEST(Phase2CodecTest, ParsesAndValidatesVlessRealityUri) {
    const std::string uri =
        "vless://550e8400-e29b-41d4-a716-446655440000@edge.example.net:443"
        "?encryption=none&flow=xtls-rprx-vision&security=reality"
        "&sni=www.cloudflare.com&fp=chrome"
        "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab23cd&type=tcp#NL%20Reality";
    const auto r = parse_phase2_uri(uri);
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(r.spec.protocol, Phase2Protocol::Vless);
    EXPECT_EQ(r.spec.host, "edge.example.net");
    EXPECT_EQ(r.spec.port, 443U);
    EXPECT_EQ(r.spec.uuid_or_password, "550e8400-e29b-41d4-a716-446655440000");
    EXPECT_EQ(r.spec.security, "reality");
    EXPECT_EQ(r.spec.sni, "www.cloudflare.com");
    EXPECT_EQ(r.spec.fingerprint, "chrome");
    EXPECT_EQ(r.spec.public_key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    EXPECT_EQ(r.spec.short_id, "01ab23cd");
    EXPECT_EQ(r.spec.flow, "xtls-rprx-vision");
    EXPECT_EQ(r.spec.label, "NL Reality");

    const std::string js = phase2_spec_to_json(r.spec);
    EXPECT_NE(js.find("\"protocol\":\"vless\""), std::string::npos);
    EXPECT_NE(js.find("\"security\":\"reality\""), std::string::npos);

    // Reject bad UUID and missing pbk under reality.
    EXPECT_FALSE(parse_phase2_uri("vless://not-a-uuid@edge.example.net:443?security=tls").ok);
    EXPECT_FALSE(parse_phase2_uri("vless://550e8400-e29b-41d4-a716-446655440000@edge.example.net:443?security=reality&sni=a.com").ok);
    EXPECT_FALSE(parse_phase2_uri("vless://550e8400-e29b-41d4-a716-446655440000@edge.example.net:0?security=tls").ok);
}

TEST(Phase2CodecTest, ParsesShadowsocksSip002AndLegacyAndRejectsWeakCiphers) {
    // base64("aes-256-gcm:secretPass123") = "YWVzLTI1Ni1nY206c2VjcmV0UGFzczEyMw=="
    const auto r1 = parse_phase2_uri("ss://YWVzLTI1Ni1nY206c2VjcmV0UGFzczEyMw==@ss.example.org:8388#DE%20SS");
    ASSERT_TRUE(r1.ok) << r1.error;
    EXPECT_EQ(r1.spec.protocol, Phase2Protocol::Shadowsocks);
    EXPECT_EQ(r1.spec.cipher, "aes-256-gcm");
    EXPECT_EQ(r1.spec.uuid_or_password, "secretPass123");
    EXPECT_EQ(r1.spec.host, "ss.example.org");
    EXPECT_EQ(r1.spec.port, 8388U);
    EXPECT_EQ(r1.spec.label, "DE SS");

    // base64("chacha20-ietf-poly1305:pw@198.51.100.2:443") = "Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwd0AxOTguNTEuMTAwLjI6NDQz"
    const auto r2 = parse_phase2_uri("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwd0AxOTguNTEuMTAwLjI6NDQz#Legacy");
    ASSERT_TRUE(r2.ok) << r2.error;
    EXPECT_EQ(r2.spec.cipher, "chacha20-ietf-poly1305");
    EXPECT_EQ(r2.spec.host, "198.51.100.2");
    EXPECT_EQ(r2.spec.port, 443U);

    // Reject weak cipher rc4-md5 ("cmM0LW1kNTpwYXNz").
    const auto weak = parse_phase2_uri("ss://cmM0LW1kNTpwYXNz@ss.example.org:8388");
    EXPECT_FALSE(weak.ok);
}

TEST(Phase2CodecTest, ParsesTrojanUriAndXrayJsonOutbound) {
    const auto tr = parse_phase2_uri("trojan://MyStr0ngPass@tr.example.net:443?sni=tr.example.net&alpn=h2,http/1.1#FI-Trojan");
    ASSERT_TRUE(tr.ok) << tr.error;
    EXPECT_EQ(tr.spec.protocol, Phase2Protocol::Trojan);
    EXPECT_EQ(tr.spec.uuid_or_password, "MyStr0ngPass");
    EXPECT_EQ(tr.spec.sni, "tr.example.net");
    EXPECT_EQ(tr.spec.security, "tls");
    EXPECT_FALSE(parse_phase2_uri("trojan://@tr.example.net:443").ok);

    const std::string xray_json = R"({
      "outbounds": [{
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
          "vnext": [{
            "address": "203.0.113.10",
            "port": 443,
            "users": [{
              "id": "550e8400-e29b-41d4-a716-446655440000",
              "encryption": "none",
              "flow": "xtls-rprx-vision"
            }]
          }]
        },
        "streamSettings": {
          "network": "tcp",
          "security": "reality",
          "realitySettings": {
            "serverName": "example.com",
            "fingerprint": "chrome",
            "publicKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "shortId": "a1b2"
          }
        }
      }]
    })";
    const auto xr = parse_phase2_profile(xray_json);
    ASSERT_TRUE(xr.ok) << xr.error;
    EXPECT_EQ(xr.spec.protocol, Phase2Protocol::Vless);
    EXPECT_EQ(xr.spec.host, "203.0.113.10");
    EXPECT_EQ(xr.spec.port, 443U);
    EXPECT_EQ(xr.spec.security, "reality");
    EXPECT_EQ(xr.spec.sni, "example.com");
    EXPECT_EQ(xr.spec.public_key, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    EXPECT_EQ(xr.spec.short_id, "a1b2");
}

TEST(Phase2CodecTest, ValidatesHttpsSubscriptionUrlAndDecodesBase64Payload) {
    EXPECT_TRUE(validate_subscription_url("https://sub.example.net/v1/feed?token=abc").ok);
    EXPECT_TRUE(validate_subscription_url("https://fdroid.org/feed").ok);
    EXPECT_FALSE(validate_subscription_url("http://sub.example.net/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://user:pass@sub.example.net/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://127.0.0.1/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://127.0.0.1./feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://localhost./feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://0177.0.0.1/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://0x7f.0.0.1/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://127.1/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://192.168.1.1/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://169.254.169.254/latest").ok);
    EXPECT_FALSE(validate_subscription_url("https://[::1]/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://[::127.0.0.1]/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://[::ffff:0:127.0.0.1]/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://[64:ff9b::127.0.0.1]/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://-bad.example.net/feed").ok);
    EXPECT_FALSE(validate_subscription_url("https://sub..example.net/feed").ok);
    EXPECT_FALSE(parse_phase2_uri("trojan://pw@tr.example.net:443?security=reality").ok);
    EXPECT_FALSE(parse_phase2_uri("vless://550e8400-e29b-41d4-a716-446655440000@edge.example.net:443?sni=%ZZ").ok);

    // Base64 of two URIs separated by newline.
    const std::string plain =
        "vless://550e8400-e29b-41d4-a716-446655440000@a.example.net:443?security=tls&sni=a.example.net#NodeA\n"
        "trojan://pass123@b.example.net:443?sni=b.example.net#NodeB\n"
        "http://ignored.example.net\n";
    const auto sub1 = parse_subscription_payload(plain);
    ASSERT_TRUE(sub1.ok) << sub1.error;
    ASSERT_EQ(sub1.entries.size(), 2U);
    EXPECT_EQ(sub1.entries[0].scheme, "vless");
    EXPECT_EQ(sub1.entries[0].label, "NodeA");
    EXPECT_EQ(sub1.entries[1].scheme, "trojan");
    EXPECT_EQ(sub1.skipped, 1U);

    // Base64 of "trojan://pass123@b.example.net:443?sni=b.example.net#NodeB\n"
    const auto sub2 = parse_subscription_payload(
        "dHJvamFuOi8vcGFzczEyM0BiLmV4YW1wbGUubmV0OjQ0Mz9zbmk9Yi5leGFtcGxlLm5ldCNOb2RlQgo=");
    ASSERT_TRUE(sub2.ok) << sub2.error;
    ASSERT_EQ(sub2.entries.size(), 1U);
    EXPECT_EQ(sub2.entries[0].scheme, "trojan");
    EXPECT_EQ(sub2.entries[0].label, "NodeB");
}

}  // namespace
