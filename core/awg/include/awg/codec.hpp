#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "awg/profile.hpp"

namespace awgcore::awg {

struct AmneziaContainerConfig {
    std::string container;
    std::string config_section_name;
    std::string port;
    std::string transport_proto{"udp"};
    std::string last_config;
    std::optional<AwgProfile> awg_profile;
    std::map<std::string, std::string> extra_fields;
};

struct AmneziaAvailableCountry {
    std::string server_country_code;
    std::string server_country_code_l10n;
    std::string server_country_name;
    std::vector<std::string> available_protocols;
};

struct AmneziaApiConfig {
    std::string service_type;
    std::string service_protocol;
    std::string user_country_code;
    std::string server_country_code;
    std::string server_country_code_l10n;
    std::string server_country_name;
    std::string vpn_key;
    std::string subscription_end_date;
    std::string public_key_expires_at;
    std::vector<AmneziaAvailableCountry> available_countries;
    int active_device_count{0};
    int max_device_count{0};
    bool subscription_expired_by_server{false};
};

struct AmneziaAuthData {
    std::string api_key;
};

struct AmneziaServerRecord {
    std::string name;
    std::string description;
    int format_version{1};
    bool name_overridden_by_user{false};
    int config_version{0};
    std::string crc;
    std::string host_name;
    std::uint16_t port{0};
    std::string user_name;
    std::string password;
    std::string auth_method;
    std::string key_path;
    std::string proxy_jump;
    std::string pinned_host_key;
    std::string default_container{"amnezia-awg2"};
    std::string dns1;
    std::string dns2;
    std::vector<AmneziaContainerConfig> containers;
    std::vector<SendPayloadSpec> send_payload;
    std::string cascade_endpoint;
    std::uint16_t cascade_port{0};
    std::optional<AmneziaApiConfig> api_config;
    std::optional<AmneziaAuthData> auth_data;

    bool is_admin_record() const noexcept {
        return !user_name.empty() || !auth_method.empty() || !key_path.empty();
    }
    bool is_gateway_subscription() const noexcept {
        return config_version == 2 || api_config.has_value() ||
               (auth_data.has_value() && !auth_data->api_key.empty());
    }
};

struct AmneziaBackup {
    std::vector<AmneziaServerRecord> servers;
    int default_server_index{0};
    std::map<std::string, std::string> extra_settings;
};

struct GatewayExtractedConfig {
    std::string raw_conf;
    std::string uapi_config;
    std::string dns1;
    std::string dns2;
    std::string host_name;
    std::string description;
    std::string server_name;
    std::string service_info_json;
    std::string expires_at;
};

std::string base64_encode(std::span<const std::uint8_t> data);
Result<std::vector<std::uint8_t>> base64_decode(std::string_view text);
std::string base64url_encode_unpadded(std::span<const std::uint8_t> data);
Result<std::vector<std::uint8_t>> base64url_decode(std::string_view text);

Result<std::vector<std::uint8_t>> qcompress(std::span<const std::uint8_t> data, int level = 6);
Result<std::vector<std::uint8_t>> quncompress(std::span<const std::uint8_t> compressed,
                                              std::size_t max_output_bytes = 4U * 1024U * 1024U);

Result<std::string> encode_vpn_uri(std::string_view json_payload, bool v2_header = false);
Result<std::string> encode_vpn_uri_v2(std::string_view json_payload);
Result<std::string> decode_vpn_uri(std::string_view vpn_uri);

Result<std::vector<SendPayloadSpec>> parse_send_payload_json(std::string_view json_text);
std::string serialize_send_payload_json(std::span<const SendPayloadSpec> specs);

Result<AmneziaServerRecord> parse_vpn_json(std::string_view json_text);
Result<std::string> export_vpn_json(const AmneziaServerRecord& record, bool pretty = true);
Result<AmneziaServerRecord> import_vpn_uri_or_json(std::string_view input);
Result<std::string> export_vpn_uri(const AmneziaServerRecord& record, bool v2_header = false);

std::string recommended_amnezia_container(const AwgProfile& profile);
Result<AwgProfile> extract_awg_profile(const AmneziaServerRecord& record, const ParseOptions& opts = {});
Result<AmneziaServerRecord> server_record_from_profile(
    const AwgProfile& profile, std::string_view description = "", std::string_view container_name = "amnezia-awg2");

Result<std::string> export_profile_vpn_uri(const AwgProfile& profile, std::string_view description = "");
Result<AwgProfile> import_profile_vpn_uri(std::string_view vpn_uri, const ParseOptions& opts = {});

Result<AmneziaBackup> parse_backup_json(std::string_view json_text);
Result<std::string> export_backup_json(const AmneziaBackup& backup, bool pretty = true);

Result<AwgProfile> import_profile_auto(std::string_view raw_content,
                                       std::string_view filename_hint = "",
                                       const ParseOptions& opts = {});
Result<AwgProfile> import_qr_payload(std::string_view qr_text, const ParseOptions& opts = {});

Result<GatewayExtractedConfig> extract_gateway_response_config(
    std::string_view response_json,
    std::string_view client_private_key_b64,
    std::string_view primary_dns = "",
    std::string_view secondary_dns = "",
    const ParseOptions& opts = {});

Result<std::string> build_premium_v2_vpn_key(
    std::string_view name,
    std::string_view description,
    std::string_view service_type,
    std::string_view service_protocol,
    std::string_view user_country_code,
    std::string_view api_key);

}  // namespace awgcore::awg
