#include "awg/codec.hpp"
#include <array>
#include <cstdint>
#include "m2_vectors.hpp"
#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace {
using namespace awgcore::awg;

std::string test_key(std::uint8_t seed) {
    std::array<std::uint8_t, 32> raw{};
    for (std::size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<std::uint8_t>(seed + i * 5U);
    return encode_wg_key_base64(raw);
}

TEST(AwgCodecTest, QCompressZipBombTrailingAndVpnUriV1V2) {
    const std::string sample = "{\"description\":\"Test\",\"hostName\":\"198.51.100.10\"}";
    const std::span<const std::uint8_t> bytes(reinterpret_cast<const std::uint8_t*>(sample.data()), sample.size());
    const auto comp = qcompress(bytes);
    ASSERT_TRUE(comp.ok) << comp.error;
    ASSERT_GE(comp.value.size(), 6U);
    const auto uncomp = quncompress(comp.value);
    ASSERT_TRUE(uncomp.ok) << uncomp.error;
    EXPECT_EQ(std::string(uncomp.value.begin(), uncomp.value.end()), sample);

    std::vector<std::uint8_t> bomb = comp.value;
    bomb[0] = 0x7FU;
    EXPECT_FALSE(quncompress(bomb, 1024U).ok);

    std::vector<std::uint8_t> trailing = comp.value;
    trailing.push_back(0xAAU);
    EXPECT_FALSE(quncompress(trailing).ok);

    const auto uri_v1 = encode_vpn_uri(sample, false);
    ASSERT_TRUE(uri_v1.ok) << uri_v1.error;
    EXPECT_EQ(uri_v1.value.find('='), std::string::npos);
    const auto dec_v1 = decode_vpn_uri(uri_v1.value);
    ASSERT_TRUE(dec_v1.ok) << dec_v1.error;
    EXPECT_EQ(dec_v1.value, sample);

    const std::string v2_json = "{\"config_version\":2,\"name\":\"Premium-V2\",\"auth_data\":{\"api_key\":\"k-v2\"}}";
    const auto uri_v2 = encode_vpn_uri_v2(v2_json);
    ASSERT_TRUE(uri_v2.ok) << uri_v2.error;
    const auto raw_v2 = base64url_decode(uri_v2.value.substr(6));
    ASSERT_TRUE(raw_v2.ok);
    ASSERT_GE(raw_v2.value.size(), 8U);
    EXPECT_EQ(raw_v2.value[0], 0x00U);
    EXPECT_EQ(raw_v2.value[3], 0xFFU);
    const auto dec_v2 = decode_vpn_uri(uri_v2.value);
    ASSERT_TRUE(dec_v2.ok) << dec_v2.error;
    EXPECT_EQ(dec_v2.value, v2_json);

    std::string p255 = "{\"description\":\"";
    const std::string suf = "\",\"hostName\":\"198.51.100.1\"}";
    p255.append(255U - p255.size() - suf.size(), 'X');
    p255 += suf;
    const auto uri_255 = encode_vpn_uri(p255, false);
    ASSERT_TRUE(uri_255.ok);
    const auto dec_255 = decode_vpn_uri(uri_255.value);
    ASSERT_TRUE(dec_255.ok) << dec_255.error;
    EXPECT_EQ(dec_255.value, p255);
}

TEST(AwgCodecTest, VpnV2PlaceholdersInjectionAndBackupImport) {
    const std::string priv = test_key(21), pub = test_key(22), hpk = test_key(23), psk = test_key(24);
    const std::string conf = "[Interface]\\nAddress = 10.8.1.3/32\\nDNS = ${PRIMARY_DNS}, $SECONDARY_DNS\\n"
                             "PrivateKey = " + priv + "\\nS1 = 12\\nS2 = 12\\nS3 = 12\\nS4 = 12\\n"
                             "H1 = 1001\\nH2 = 2001\\nH3 = 3001\\nH4 = 4001\\nHeaderProtectionKey = " + hpk +
                             "\\n[Peer]\\nPublicKey = " + pub + "\\nPresharedKey = " + psk +
                             "\\nAllowedIPs = 0.0.0.0/0\\nEndpoint = 198.51.100.55:36343\\n";
    const std::string vpn_json =
        "{\"config_version\":2,\"description\":\"Amnezia-V2\",\"defaultContainer\":\"amnezia-awg2\","
        "\"dns1\":\"172.29.172.254\",\"dns2\":\"1.1.1.1\",\"auth_data\":{\"api_key\":\"test-key\"},"
        "\"api_config\":{\"service_type\":\"amnezia-premium\",\"service_protocol\":\"awg\"},"
        "\"containers\":[{\"container\":\"amnezia-awg2\",\"awg\":{\"last_config\":{\"config\":\"" +
        conf + "\",\"mtu\":\"1376\"}}}]}";

    const auto imported = import_profile_auto(vpn_json, "test.vpn");
    ASSERT_TRUE(imported.ok) << imported.error;
    EXPECT_EQ(imported.value.name, "Amnezia-V2");
    EXPECT_EQ(imported.value.interface.mtu, 1376U);
    ASSERT_EQ(imported.value.interface.dns.size(), 2U);
    EXPECT_EQ(imported.value.interface.dns[0], "172.29.172.254");
    EXPECT_EQ(imported.value.interface.dns[1], "1.1.1.1");

    const std::string evil_json =
        "{\"defaultContainer\":\"amnezia-awg\",\"dns1\":\"1.1.1.1\\nMTU = 9000\","
        "\"containers\":[{\"container\":\"amnezia-awg\",\"awg\":{\"last_config\":{\"config\":\"" + conf + "\"}}}]}";
    EXPECT_FALSE(import_profile_auto(evil_json, "evil.vpn").ok);

    std::string deep(66U, '[');
    deep.append(66U, ']');
    EXPECT_FALSE(parse_vpn_json(deep).ok);

    const std::string backup_json =
        "{\"Servers\":{\"defaultServerIndex\":1,\"serversList\":["
        "{\"description\":\"Srv0\",\"hostName\":\"198.51.100.1\"},"
        "{\"description\":\"Srv1\",\"defaultContainer\":\"amnezia-awg2\",\"dns1\":\"1.1.1.1\",\"dns2\":\"9.9.9.9\","
        "\"containers\":[{\"container\":\"amnezia-awg2\",\"awg\":{\"last_config\":{\"config\":\"" + conf + "\"}}}]}"
        "]}}";
    const auto backup = parse_backup_json(backup_json);
    ASSERT_TRUE(backup.ok) << backup.error;
    EXPECT_EQ(backup.value.default_server_index, 1);
    ASSERT_EQ(backup.value.servers.size(), 2U);
    const auto qr_prof = import_qr_payload("  " + encode_vpn_uri(vpn_json, true).value + "\n");
    ASSERT_TRUE(qr_prof.ok) << qr_prof.error;
    EXPECT_EQ(qr_prof.value.interface.mtu, 1376U);

    const auto bk_auto = import_profile_auto(backup_json, "export.backup");
    ASSERT_TRUE(bk_auto.ok) << bk_auto.error;
    EXPECT_EQ(bk_auto.value.name, "Srv1");


}

TEST(AwgCodecTest, RoundTripsIpv6PeerAndTransportOptionsThroughBackupAndUri) {
    const auto parsed = parse_conf(
        "[Interface]\nPrivateKey = " + test_key(1) +
        "\nAddress = 10.1.2.3/32\nDNS = 1.1.1.1, 2001:db8::1\nMTU = 1320\n"
        "S1 = 13\nS2 = 14\nS3 = 15\nS4 = 16\nHeaderProtectionKey = " + test_key(2) +
        "\nH1 = 100-110\nH2 = 200\nH3 = 300\nH4 = 400\n"
        "RandomTrailers = off\nDisableCookies = on\nI1 = <b 0xaabb>\n"
        "[Peer]\nPublicKey = " + test_key(3) + "\nPresharedKey = " + test_key(4) +
        "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = [2001:db8::2]:51820\nPersistentKeepalive = 25\n");
    ASSERT_TRUE(parsed.ok) << parsed.error;
    auto profile = parsed.value;
    profile.cascade_endpoint = "relay.example.org";
    profile.cascade_port = 443;
    const auto payload = parse_send_payload_json(R"([{"endpoint":"192.0.2.1:1234","protocol":"TCP",
        "timeout_ms":1500,"payload":"<b 0x1234>","expected_response":"ok"}])");
    ASSERT_TRUE(payload.ok) << payload.error;
    profile.send_payload = payload.value;
    const auto uri = export_profile_vpn_uri(profile, "Sample");
    ASSERT_TRUE(uri.ok) << uri.error;
    const auto server = import_vpn_uri_or_json(uri.value);
    ASSERT_TRUE(server.ok) << server.error;
    EXPECT_EQ(server.value.host_name, "2001:db8::2");
    ASSERT_EQ(server.value.containers.size(), 1U);
    EXPECT_EQ(server.value.containers[0].port, "51820");
    AmneziaBackup backup;
    backup.servers.emplace_back();
    backup.servers.push_back(server.value);
    backup.default_server_index = 1;
    const auto json = export_backup_json(backup);
    ASSERT_TRUE(json.ok);
    const auto restored = import_profile_auto(json.value, "sample.backup");
    ASSERT_TRUE(restored.ok) << restored.error;
    EXPECT_EQ(to_conf(restored.value), to_conf(profile));
    EXPECT_EQ(restored.value.cascade_endpoint, profile.cascade_endpoint);
    EXPECT_EQ(restored.value.cascade_port, 443);
    ASSERT_EQ(restored.value.send_payload.size(), 1U);
    EXPECT_EQ(restored.value.send_payload.front().protocol, "tcp");
    EXPECT_EQ(serialize_send_payload_json(restored.value.send_payload),
              serialize_send_payload_json(payload.value));
    const auto normalized = to_router_normalized_conf(restored.value);
    ASSERT_TRUE(normalized.ok);
    EXPECT_NE(normalized.value.find("Table = off"), std::string::npos);
    EXPECT_NE(normalized.value.find("MTU = 1280"), std::string::npos);
    EXPECT_EQ(normalized.value.find("DNS ="), std::string::npos);
}

TEST(AwgCodecTest, PreservesEscapesAndNestedMetadataInBothJsonFormats) {
    const auto server = parse_vpn_json(R"({
        "description":"line\n\"quoted\"\\\t\uD83D\uDE80", "config_version":2,
        "format_version":2, "nameOverriddenByUser":true, "port":443,
        "userName":"test", "authMethod":"key", "auth_data":{"api_key":"fixture"},
        "api_config":{"service_type":"fixture","service_protocol":"awg",
          "user_country_code":"XX","server_country_code":"YY",
          "subscription":{"end_date":"2030-01-01"},"public_key":{"expires_at":"2029-01-01"},
          "active_device_count":1,"max_device_count":3,"subscription_expired_by_server":false,
          "available_countries":[{"server_country_code":"XX","server_country_name":"Test",
            "server_country_code_l10n":"xx","available_protocols":["awg","wg"]}]}
    })");
    ASSERT_TRUE(server.ok) << server.error;
    EXPECT_TRUE(server.value.is_admin_record());
    EXPECT_EQ(server.value.description, "line\n\"quoted\"\\\t\xf0\x9f\x9a\x80");
    for (bool pretty : {false, true}) {
        const auto json = export_vpn_json(server.value, pretty);
        ASSERT_TRUE(json.ok);
        const auto decoded = import_vpn_uri_or_json(json.value);
        ASSERT_TRUE(decoded.ok) << decoded.error;
        EXPECT_EQ(decoded.value.description, server.value.description);
        ASSERT_TRUE(decoded.value.api_config);
        const auto& api = *decoded.value.api_config;
        EXPECT_EQ(api.max_device_count, 3);
        EXPECT_EQ(api.public_key_expires_at, "2029-01-01");
        EXPECT_EQ(api.subscription_end_date, "2030-01-01");
        ASSERT_EQ(api.available_countries.size(), 1U);
        EXPECT_EQ(api.available_countries.front().available_protocols.size(), 2U);
        ASSERT_TRUE(decoded.value.auth_data);
        EXPECT_EQ(decoded.value.auth_data->api_key, "fixture");
        EXPECT_FALSE(extract_awg_profile(decoded.value).ok);
    }
}

TEST(AwgCodecTest, RejectsInvalidEnvelopesAndMalformedJson) {
    for (const auto* json : {R"({"name":"\ud800"})", R"({"name":"\udc00"})",
                             R"({"name":"\q"})", R"({"name":"\u12g4"})",
                             R"({"containers":false})", R"({"api_config":{"available_countries":[1]}})",
                             R"({"port":01})", R"({"port":1e})", R"({"port":2.})",
                             R"({"cascade_port":65536})", R"({"name":"ok"} garbage)"}) {
        EXPECT_FALSE(parse_vpn_json(json).ok) << json;
    }
    for (const auto* json : {"{}", "[null]", "[{}]", R"([{"endpoint":"a","timeout_ms":-1}])",
                             R"([{"endpoint":"a","payload":false}])"}) {
        EXPECT_FALSE(parse_send_payload_json(json).ok) << json;
    }
    EXPECT_FALSE(parse_backup_json(R"({"Servers/serversList":[null]})").ok);
    EXPECT_FALSE(import_profile_auto(R"({"serversList":[]})").ok);
    EXPECT_FALSE(export_profile_vpn_uri(AwgProfile{}).ok);
    EXPECT_FALSE(import_profile_auto("vpn://!").ok);
}

}  // namespace

namespace {
TEST(AwgCodecTest, NestedTransportSurvivesBackupReimport) {
    const auto input = R"({"serversList":[{"defaultContainer":"amnezia-awg","containers":[
        {"container":"amnezia-awg","awg":{"last_config":{
        "send_payload":[{"endpoint":"192.0.2.1:1234","payload":"<b 0x1234>"}],
        "cascade_endpoint":"relay.example.org","cascade_port":443,
        "config":"[Interface]\nPrivateKey = )" + test_key(1) +
        "\\n[Peer]\\nPublicKey = " + test_key(2) + R"(\nEndpoint = 192.0.2.3:51820\n"}}}]}]})";
    auto backup = parse_backup_json(input);
    ASSERT_TRUE(backup.ok) << backup.error;
    ASSERT_EQ(backup.value.servers.size(), 1U);
    const auto before = extract_awg_profile(backup.value.servers[0]);
    ASSERT_TRUE(before.ok) << before.error;
    ASSERT_EQ(before.value.send_payload.size(), 1U);
    const auto encoded = export_backup_json(backup.value);
    ASSERT_TRUE(encoded.ok);
    const auto after = import_profile_auto(encoded.value, "sample.backup");
    ASSERT_TRUE(after.ok) << after.error;
    EXPECT_EQ(after.value.cascade_endpoint, "relay.example.org");
    EXPECT_EQ(after.value.cascade_port, 443);
    ASSERT_EQ(after.value.send_payload.size(), 1U);
    EXPECT_EQ(after.value.send_payload.front().payload, "<b 0x1234>");
}

TEST(AwgCodecTest, DnsSubstitutionAcceptsOnlySingleLiteralsAndBoundsExpansion) {
    AmneziaServerRecord server;
    server.dns2 = "192.0.2.1";
    auto& cfg = server.containers.emplace_back();
    cfg.container = server.default_container = "amnezia-awg";
    cfg.config_section_name = "awg";
    cfg.last_config = "[Interface]\nDNS = $PRIMARY_DNS\nPrivateKey = " + test_key(1) +
        "\n[Peer]\nPublicKey = " + test_key(2) + "\nEndpoint = 192.0.2.3:51820\n";
    for (auto dns : {"$SECONDARY_DNS", "1.1.1.1,8.8.8.8"}) {
        server.dns1 = dns;
        EXPECT_FALSE(extract_awg_profile(server).ok);
    }
    server.dns1 = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff";
    ASSERT_TRUE(extract_awg_profile(server).ok);
    cfg.last_config += "#";
    cfg.last_config.resize(1024U * 1024U - 12U, ' ');
    cfg.last_config += "$PRIMARY_DNS";
    const auto result = extract_awg_profile(server);
    EXPECT_FALSE(result.ok);
    EXPECT_NE(result.error.find("DNS expansion"), std::string::npos);
}
}  // namespace

namespace {
TEST(AwgCodecTest, ReplaysCodecVectors) {
    namespace sample = vectors::qcompress_empty_and_sample;
    namespace v1 = vectors::vpn_uri_v1_255_byte_disambiguation;
    namespace v2 = vectors::vpn_uri_v2_magic_000000ff;
    namespace cap = vectors::zip_bomb_4mib_cap_reject;
    namespace dns = vectors::dns_placeholder_ini_injection_reject;
    namespace backup = vectors::backup_default_server_index_extract;

    for (const std::string input : {"", sample::payload}) {
        const std::vector<std::uint8_t> bytes(input.begin(), input.end());
        const auto compressed = qcompress(bytes);
        ASSERT_TRUE(compressed.ok);
        const auto result = quncompress(compressed.value);
        EXPECT_EQ(result.ok, sample::expect_ok);
        EXPECT_EQ(result.value, bytes);
    }
    const auto oversized = qcompress(std::vector<std::uint8_t>(cap::max_output_bytes + 1U));
    ASSERT_TRUE(oversized.ok);
    EXPECT_EQ(quncompress(oversized.value).ok, cap::expect_ok);
    const std::string body(v1::payload_len, 'X');
    const auto uri = encode_vpn_uri(body, v1::v2_header);
    ASSERT_TRUE(uri.ok);
    const auto decoded = decode_vpn_uri(uri.value);
    EXPECT_EQ(decoded.ok, v1::expect_ok);
    EXPECT_EQ(decoded.value, body);
    const auto encoded = encode_vpn_uri(sample::payload, v2::v2_header);
    ASSERT_TRUE(encoded.ok);
    const auto raw = base64url_decode(encoded.value.substr(6));
    ASSERT_TRUE(raw.ok);
    ASSERT_GE(raw.value.size(), 4U);
    std::string magic;
    for (unsigned i = 0; i < 4; ++i) {
        magic += "0123456789abcdef"[raw.value[i] >> 4];
        magic += "0123456789abcdef"[raw.value[i] & 15];
    }
    EXPECT_EQ(magic, v2::magic_hex);
    EXPECT_EQ(decode_vpn_uri(encoded.value).ok, v2::expect_ok);

    AmneziaBackup data;
    data.default_server_index = backup::default_server_index;
    data.servers.emplace_back();
    auto& server = data.servers.emplace_back();
    server.description = "Selected";
    auto& cfg = server.containers.emplace_back();
    cfg.container = server.default_container = "amnezia-awg";
    cfg.config_section_name = "awg";
    cfg.last_config = "[Interface]\nPrivateKey = " + test_key(1) +
        "\nDNS = $PRIMARY_DNS\n[Peer]\nPublicKey = " + test_key(2) + "\nEndpoint = 192.0.2.3:51820\n";
    server.dns1 = dns::dns1;
    EXPECT_EQ(extract_awg_profile(server).ok, dns::expect_ok);
    server.dns1 = "192.0.2.2";
    const auto json = export_backup_json(data);
    ASSERT_TRUE(json.ok);
    const auto selected = import_profile_auto(json.value, "sample.backup");
    EXPECT_EQ(selected.ok, backup::expect_ok);
    EXPECT_EQ(selected.value.name, "Selected");
}
}  // namespace

namespace {
TEST(AwgCodecTest, LimitsEveryContainerIncludingEmptyLeaves) {
    const auto nested = [](const char* leaf) {
        return R"({"extra":)" + std::string(63, '[') + leaf + std::string(63, ']') + "}";
    };
    EXPECT_TRUE(parse_vpn_json(nested("1")).ok);
    EXPECT_FALSE(parse_vpn_json(nested("[]")).ok);
    EXPECT_FALSE(parse_vpn_json(nested("{}")).ok);
}

TEST(AwgCodecTest, RejectsMalformedNestedTransport) {
    const auto prefix = R"({"containers":[{"container":"amnezia-awg","awg":{"last_config":{
        "config":"[Interface]\nPrivateKey = )" + test_key(1) + "\\n[Peer]\\nPublicKey = " +
        test_key(2) + R"(\nEndpoint = 192.0.2.3:51820\n",)";
    const std::string suffix = "}}}]}";
    EXPECT_TRUE(import_profile_auto(prefix + R"("send_payload":[])" + suffix).ok);
    for (auto field : {R"("send_payload":false)", R"("cascade_port":65536)",
                       R"("cascade_port":-1)", R"("cascade_port":"bad")", R"("cascade_endpoint":[])"}) {
        EXPECT_FALSE(import_profile_auto(prefix + field + suffix).ok) << field;
    }
}

TEST(AwgCodecTest, DecodesUpstreamV2ZlibRawDeflateAndSchemelessBase64Url) {
    const std::string payload = R"({"config_version":2,"name":"Amnezia-Prod","auth_data":{"api_key":"secret-k"}})";
    const std::span<const std::uint8_t> bytes(reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size());
    const auto comp = qcompress(bytes);
    ASSERT_TRUE(comp.ok) << comp.error;
    ASSERT_GT(comp.value.size(), 10U);

    // (a) Upstream 0x000000ff + zlib stream (Qt qCompress().mid(4))
    std::vector<std::uint8_t> upstream_v2{0x00U, 0x00U, 0x00U, 0xFFU};
    upstream_v2.insert(upstream_v2.end(), comp.value.begin() + 4, comp.value.end());
    const auto unc_zlib = quncompress(upstream_v2);
    ASSERT_TRUE(unc_zlib.ok) << unc_zlib.error;
    EXPECT_EQ(std::string(unc_zlib.value.begin(), unc_zlib.value.end()), payload);

    const std::string b64_v2 = base64url_encode_unpadded(upstream_v2);
    const auto dec_prefixed = decode_vpn_uri("vpn://" + b64_v2);
    ASSERT_TRUE(dec_prefixed.ok) << dec_prefixed.error;
    EXPECT_EQ(dec_prefixed.value, payload);
    const auto dec_schemeless = decode_vpn_uri(" \t" + b64_v2 + "\r\n ");
    ASSERT_TRUE(dec_schemeless.ok) << dec_schemeless.error;
    EXPECT_EQ(dec_schemeless.value, payload);

    const auto uri_v1 = encode_vpn_uri(payload, false);
    ASSERT_TRUE(uri_v1.ok);
    const auto dec_v1_schemeless = decode_vpn_uri("  " + uri_v1.value.substr(6) + "\n");
    ASSERT_TRUE(dec_v1_schemeless.ok) << dec_v1_schemeless.error;
    EXPECT_EQ(dec_v1_schemeless.value, payload);

    // (b) 0x000000ff + raw deflate stream (zlib stream minus 2-byte header and 4-byte Adler32)
    std::vector<std::uint8_t> raw_deflate_v2{0x00U, 0x00U, 0x00U, 0xFFU};
    raw_deflate_v2.insert(raw_deflate_v2.end(), comp.value.begin() + 6, comp.value.end() - 4);
    const auto unc_raw = quncompress(raw_deflate_v2);
    ASSERT_TRUE(unc_raw.ok) << unc_raw.error;
    EXPECT_EQ(std::string(unc_raw.value.begin(), unc_raw.value.end()), payload);
    const auto dec_raw = decode_vpn_uri(base64url_encode_unpadded(raw_deflate_v2));
    ASSERT_TRUE(dec_raw.ok) << dec_raw.error;
    EXPECT_EQ(dec_raw.value, payload);

    // (c) encode_vpn_uri_v2 matches upstream 0x000000ff + zlib stream (no extra 4-byte length)
    const auto enc_v2 = encode_vpn_uri_v2(payload);
    ASSERT_TRUE(enc_v2.ok) << enc_v2.error;
    const auto enc_raw = base64url_decode(enc_v2.value.substr(6));
    ASSERT_TRUE(enc_raw.ok);
    EXPECT_EQ(enc_raw.value, upstream_v2);
    const auto dec_enc_v2 = decode_vpn_uri(enc_v2.value);
    ASSERT_TRUE(dec_enc_v2.ok) << dec_enc_v2.error;
    EXPECT_EQ(dec_enc_v2.value, payload);

    // Zip-bomb cap and trailing-byte rejection on 0x000000ff streams
    std::vector<std::uint8_t> trailing_v2 = upstream_v2;
    trailing_v2.push_back(0x55U);
    EXPECT_FALSE(quncompress(trailing_v2).ok);
    EXPECT_FALSE(decode_vpn_uri(base64url_encode_unpadded(trailing_v2)).ok);
    EXPECT_FALSE(quncompress(upstream_v2, payload.size() - 1U).ok);
    EXPECT_FALSE(quncompress(raw_deflate_v2, payload.size() - 1U).ok);
    std::vector<std::uint8_t> trailing_raw = raw_deflate_v2;
    trailing_raw.push_back(0x55U);
    EXPECT_FALSE(quncompress(trailing_raw).ok);
}

TEST(AwgCodecTest, BareConfigJsonAndGatewayResponseFormats) {
    const std::string priv = test_key(31), pub = test_key(32), hpk = test_key(33), psk = test_key(34);
    const std::string ini_with_priv =
        "[Interface]\nAddress = 10.8.1.5/32\nDNS = 172.29.172.254, 1.1.1.1\nPrivateKey = " + priv +
        "\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 1001\nH2 = 2001\nH3 = 3001\nH4 = 4001\nHeaderProtectionKey = " +
        hpk + "\n[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk +
        "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.77:51820\n";
    auto escape_json = [](std::string_view s) {
        std::string out;
        for (char c : s) {
            if (c == '\n') out += "\\n";
            else if (c == '"') out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else out.push_back(c);
        }
        return out;
    };

    // Bare {"config": "[Interface]..."} via import_profile_auto
    const auto bare = import_profile_auto(R"({"config":")" + escape_json(ini_with_priv) + R"("})");
    ASSERT_TRUE(bare.ok) << bare.error;
    EXPECT_EQ(bare.value.interface.private_key, priv);
    EXPECT_EQ(bare.value.peers.front().public_key, pub);

    // Format (1a): {"config": "vpn://..."} with stringified last_config + $WIREGUARD_CLIENT_PRIVATE_KEY + service_info
    const std::string tmpl_ini =
        "[Interface]\nAddress = 10.8.1.5/32\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\nPrivateKey = $WIREGUARD_CLIENT_PRIVATE_KEY\n"
        "S1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 1001\nH2 = 2001\nH3 = 3001\nH4 = 4001\nHeaderProtectionKey = " +
        hpk + "\n[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk +
        "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.77:51820\n";
    const std::string lc_json = R"({"config":")" + escape_json(tmpl_ini) + R"(","mtu":"1376"})";
    const std::string v2_str_lc =
        R"({"config_version":2,"description":"Amnezia-NL","name":"NL-01","hostName":"198.51.100.77",)"
        R"("dns1":"172.29.172.254","dns2":"1.1.1.1","defaultContainer":"amnezia-awg2",)"
        R"("containers":[{"container":"amnezia-awg2","awg":{"last_config":")" + escape_json(lc_json) + R"("}}]})";
    const auto uri_v2 = encode_vpn_uri_v2(v2_str_lc);
    ASSERT_TRUE(uri_v2.ok);
    const std::string resp1 = R"({"config":")" + uri_v2.value + R"(","service_info":{"country":"NL"}})";
    const auto ex1 = extract_gateway_response_config(resp1, priv);
    ASSERT_TRUE(ex1.ok) << ex1.error;
    EXPECT_NE(ex1.value.uapi_config.find("private_key="), std::string::npos);
    EXPECT_NE(ex1.value.raw_conf.find(priv), std::string::npos);
    EXPECT_EQ(ex1.value.raw_conf.find("$WIREGUARD_CLIENT_PRIVATE_KEY"), std::string::npos);
    EXPECT_EQ(ex1.value.dns1, "172.29.172.254");
    EXPECT_EQ(ex1.value.dns2, "1.1.1.1");
    EXPECT_EQ(ex1.value.service_info_json, R"({"country":"NL"})");
    EXPECT_TRUE(parse_conf(ex1.value.raw_conf).ok);

    // Format (1b): {"config": "vpn://..."} with object last_config + ${WIREGUARD_CLIENT_PRIVATE_KEY}
    const std::string tmpl_braced =
        "[Interface]\nAddress = 10.8.1.5/32\nDNS = ${PRIMARY_DNS}, ${SECONDARY_DNS}\n"
        "PrivateKey = ${WIREGUARD_CLIENT_PRIVATE_KEY}\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\n"
        "H1 = 1001\nH2 = 2001\nH3 = 3001\nH4 = 4001\nHeaderProtectionKey = " + hpk +
        "\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.77:51820\n";
    const std::string v2_obj_lc =
        R"({"config_version":2,"description":"Amnezia-Obj","defaultContainer":"amnezia-awg2",)"
        R"("dns1":"172.29.172.254","dns2":"9.9.9.9",)"
        R"("containers":[{"container":"amnezia-awg2","awg":{"last_config":{"config":")" +
        escape_json(tmpl_braced) + R"("}}}]})";
    const auto uri_obj = encode_vpn_uri_v2(v2_obj_lc);
    ASSERT_TRUE(uri_obj.ok);
    const auto ex1b = extract_gateway_response_config(R"({"config":")" + uri_obj.value + R"("})", priv);
    ASSERT_TRUE(ex1b.ok) << ex1b.error;
    EXPECT_NE(ex1b.value.raw_conf.find(priv), std::string::npos);
    EXPECT_EQ(ex1b.value.dns2, "9.9.9.9");

    // Format (2): scheme-less base64url compressed ApiV2ServerConfig inside {"config": "..."}
    const std::string resp2 = R"({"config":")" + uri_v2.value.substr(6) + R"("})";
    const auto ex2 = extract_gateway_response_config(resp2, priv);
    ASSERT_TRUE(ex2.ok) << ex2.error;
    EXPECT_NE(ex2.value.uapi_config.find("private_key="), std::string::npos);

    // Format (3): nested {"config": "{\"config\":\"[Interface]...\"}"}
    const std::string inner_bare = R"({"config":")" + escape_json(tmpl_ini) + R"(","dns1":"1.1.1.1","dns2":"8.8.8.8"})";
    const std::string resp3 = R"({"config":")" + escape_json(inner_bare) + R"("})";
    const auto ex3 = extract_gateway_response_config(resp3, priv);
    ASSERT_TRUE(ex3.ok) << ex3.error;
    EXPECT_NE(ex3.value.raw_conf.find(priv), std::string::npos);
    EXPECT_EQ(ex3.value.dns1, "1.1.1.1");
    EXPECT_EQ(ex3.value.dns2, "8.8.8.8");

    // Format (4): raw INI inside {"config": "[Interface]..."}
    const std::string resp4 = R"({"config":")" + escape_json(tmpl_ini) + R"("})";
    const auto ex4 = extract_gateway_response_config(resp4, priv, "9.9.9.9", "1.0.0.1");
    ASSERT_TRUE(ex4.ok) << ex4.error;
    EXPECT_NE(ex4.value.uapi_config.find("private_key="), std::string::npos);
    EXPECT_EQ(ex4.value.dns1, "9.9.9.9");
    EXPECT_EQ(ex4.value.dns2, "1.0.0.1");

    // Injection rejection on newline in private key or DNS
    EXPECT_FALSE(extract_gateway_response_config(resp1, priv + "\nMTU = 9000").ok);
    EXPECT_FALSE(extract_gateway_response_config(resp4, priv, "1.1.1.1\nMTU = 9000", "").ok);
    EXPECT_FALSE(extract_gateway_response_config(resp4, priv, "1.1.1.1", "8.8.8.8\rMTU = 9000").ok);
}

TEST(AwgCodecTest, BuildsAndRoundTripsPremiumV2VpnKey) {
    const auto key = build_premium_v2_vpn_key(
        "Amnezia \"Pro\"", "Line1\nLine2", "amnezia-premium", "awg", "NL", "api-key-123");
    ASSERT_TRUE(key.ok) << key.error;
    EXPECT_TRUE(key.value.starts_with("vpn://"));

    const auto decoded = decode_vpn_uri(key.value);
    ASSERT_TRUE(decoded.ok) << decoded.error;
    const auto parsed = parse_vpn_json(decoded.value);
    ASSERT_TRUE(parsed.ok) << parsed.error;
    EXPECT_EQ(parsed.value.config_version, 2);
    EXPECT_EQ(parsed.value.name, "Amnezia \"Pro\"");
    EXPECT_EQ(parsed.value.description, "Line1\nLine2");
    ASSERT_TRUE(parsed.value.auth_data);
    EXPECT_EQ(parsed.value.auth_data->api_key, "api-key-123");
    ASSERT_TRUE(parsed.value.api_config);
    EXPECT_EQ(parsed.value.api_config->service_type, "amnezia-premium");
    EXPECT_EQ(parsed.value.api_config->service_protocol, "awg");
    EXPECT_EQ(parsed.value.api_config->user_country_code, "NL");

    EXPECT_FALSE(build_premium_v2_vpn_key("n", "d", "t", "p", "NL", "").ok);
    EXPECT_FALSE(build_premium_v2_vpn_key("bad\xff", "d", "t", "p", "NL", "k").ok);
}

TEST(AwgCodecTest, GatewayTopLevelTransportExpiresAtAndConfRoundTrip) {
    auto esc = [](std::string_view s) {
        std::string out;
        for (char c : s) {
            if (c == '"') out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else if (c == '\n') out += "\\n";
            else out.push_back(c);
        }
        return out;
    };
    const std::string priv = test_key(20);
    const std::string pub = test_key(21);
    const std::string inner_conf =
        "[Interface]\nPrivateKey = ${WIREGUARD_CLIENT_PRIVATE_KEY}\nDNS = 10.8.1.1\n";
    const std::string last_cfg =
        R"({"config":")" + esc(inner_conf) +
        R"(","client_ip":"10.8.1.5/32","server_pub_key":")" + pub +
        R"(","hostName":"198.51.100.44","port":"44321","mtu":"1360",)" +
        R"("Jc":"4","Jmin":"40","Jmax":"70","S1":"25","S2":"35",)" +
        R"("H1":"1001","H2":"2002","H3":"3003","H4":"4004"})";
    const std::string resp =
        R"({"config":")" + esc(last_cfg) +
        R"(","public_key":{"expires_at":"2027-03-04T05:06:07Z"},)" +
        R"("cascade_endpoint":"203.0.113.9","cascade_port":51822,)" +
        R"("send_payload":[{"endpoint":"203.0.113.9:443","protocol":"udp","timeout_ms":500,"payload":"<b 0xdeadbeef>"}]})";
    const auto ex = extract_gateway_response_config(resp, priv);
    ASSERT_TRUE(ex.ok) << ex.error;
    EXPECT_EQ(ex.value.expires_at, "2027-03-04T05:06:07Z");
    EXPECT_NE(ex.value.raw_conf.find("# CascadeEndpoint = 203.0.113.9:51822"), std::string::npos);
    EXPECT_NE(ex.value.raw_conf.find("# SendPayload = ["), std::string::npos);
    EXPECT_NE(ex.value.uapi_config.find("jc=4"), std::string::npos);
    EXPECT_NE(ex.value.uapi_config.find("endpoint=203.0.113.9:51822"), std::string::npos);

    const auto rt = import_profile_auto(ex.value.raw_conf, "premium.conf");
    ASSERT_TRUE(rt.ok) << rt.error;
    EXPECT_EQ(rt.value.cascade_endpoint, "203.0.113.9");
    EXPECT_EQ(rt.value.cascade_port, 51822U);
    ASSERT_EQ(rt.value.send_payload.size(), 1U);
    EXPECT_EQ(rt.value.send_payload[0].endpoint, "203.0.113.9:443");
    EXPECT_EQ(rt.value.interface.mtu, 1360U);
    ASSERT_EQ(rt.value.peers.size(), 1U);
    EXPECT_EQ(rt.value.peers[0].endpoint, "198.51.100.44:44321");
}

TEST(AwgCodecTest, SchemelessBase64UrlAutoImportAndStrictBase64Padding) {
    const auto parsed = parse_conf(
        "[Interface]\nPrivateKey = " + test_key(41) + "\nAddress = 10.9.0.2/32\n"
        "[Peer]\nPublicKey = " + test_key(42) + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.9:51820\n");
    ASSERT_TRUE(parsed.ok);
    const auto uri = export_profile_vpn_uri(parsed.value, "Schemeless");
    ASSERT_TRUE(uri.ok);
    const std::string schemeless = uri.value.substr(6);
    EXPECT_TRUE(import_vpn_uri_or_json(schemeless).ok);
    const auto auto_imp = import_profile_auto("  " + schemeless + "\n", "");
    ASSERT_TRUE(auto_imp.ok) << auto_imp.error;
    EXPECT_EQ(auto_imp.value.name, "Schemeless");
    EXPECT_FALSE(base64_decode("YWJj==").ok);
    EXPECT_FALSE(base64_decode("YW=").ok);
    EXPECT_TRUE(base64_decode("YWJ=").ok);
}
}  // namespace
