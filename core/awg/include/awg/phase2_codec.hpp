#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::awg {

enum class Phase2Protocol : std::uint8_t {
    Unknown = 0,
    Vless = 1,
    Shadowsocks = 2,
    Trojan = 3,
};

struct Phase2TransportSpec {
    Phase2Protocol protocol{Phase2Protocol::Unknown};
    std::string label;
    std::string host;
    std::uint16_t port{0};
    std::string uuid_or_password;
    std::string cipher;        // Shadowsocks AEAD method
    std::string security;      // "tls", "reality", "none"
    std::string sni;
    std::string fingerprint;
    std::string public_key;    // Reality pbk (base64url/base64)
    std::string short_id;      // Reality sid (hex)
    std::string flow;          // e.g. "xtls-rprx-vision"
    std::string network;       // "tcp", "ws", "grpc"
    std::string path;
    std::string alpn;
};

struct Phase2ParseResult {
    bool ok{false};
    Phase2TransportSpec spec;
    std::string error;
};

struct SubscriptionUrlCheck {
    bool ok{false};
    std::string normalized_url;
    std::string host;
    std::string error;
};

struct SubscriptionEntry {
    std::string raw_uri;
    std::string scheme;  // "vless", "ss", "trojan", "vpn"
    std::string label;
};

struct SubscriptionImportResult {
    bool ok{false};
    std::vector<SubscriptionEntry> entries;
    std::size_t skipped{0};
    std::string error;
};

Phase2ParseResult parse_phase2_uri(std::string_view uri);
Phase2ParseResult parse_xray_json_outbound(std::string_view json_text);
Phase2ParseResult parse_phase2_profile(std::string_view raw);
SubscriptionUrlCheck validate_subscription_url(std::string_view url);
SubscriptionImportResult parse_subscription_payload(std::string_view payload);
std::string phase2_spec_to_json(const Phase2TransportSpec& spec);
const char* phase2_protocol_name(Phase2Protocol proto) noexcept;

}  // namespace awgcore::awg
