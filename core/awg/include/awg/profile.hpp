#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "awg/uapi.hpp"

namespace awgcore::awg {

inline constexpr std::size_t kMaxConfBytes = 1024U * 1024U;
bool is_valid_ip_literal(std::string_view ip) noexcept;

template <typename T>
struct Result {
    bool ok{false};
    T value{};
    std::string error;
    std::vector<std::string> warnings;

    explicit operator bool() const noexcept { return ok; }

    static Result success(T val, std::vector<std::string> warns = {}) {
        Result r;
        r.ok = true;
        r.value = std::move(val);
        r.warnings = std::move(warns);
        return r;
    }

    static Result failure(std::string err) {
        Result r;
        r.ok = false;
        r.error = std::move(err);
        return r;
    }
};

struct Status {
    bool ok{false};
    std::string error;
    std::vector<std::string> warnings;

    explicit operator bool() const noexcept { return ok; }

    static Status success(std::vector<std::string> warns = {}) {
        Status s;
        s.ok = true;
        s.warnings = std::move(warns);
        return s;
    }

    static Status failure(std::string err) {
        Status s;
        s.ok = false;
        s.error = std::move(err);
        return s;
    }
};

struct ValidationError {
    std::string field;
    std::string message;
};

enum class ProtocolVersion : std::uint8_t {
    WireGuard10,
    Awg15,
    Awg20,
    Awg31,
};

enum class SplitMode : std::uint8_t {
    AllTraffic,
    BypassLan,
    SplitInclude,
    SplitExclude,
};

inline constexpr SplitMode kDefaultSplitMode = SplitMode::AllTraffic;

struct Uint16Range {
    std::uint16_t lo{0};
    std::uint16_t hi{0};

    constexpr bool operator==(const Uint16Range&) const noexcept = default;
    constexpr bool is_range() const noexcept { return lo != hi; }
    constexpr bool is_zero() const noexcept { return lo == 0 && hi == 0; }
    static constexpr Uint16Range single(std::uint16_t val) noexcept { return Uint16Range{val, val}; }
    std::string to_string() const;
    static std::optional<Uint16Range> parse(std::string_view text);
};

enum class CpsTagKind : std::uint8_t {
    Bytes,
    Timestamp,
    RandomBytes,
    RandomChars,
    RandomDigits,
    Counter,
    Data,
    DataString,
    DataSize,
};

struct CpsTag {
    CpsTagKind kind{CpsTagKind::Bytes};
    std::vector<std::uint8_t> bytes;
    std::uint16_t length{0};
};

struct AwgInterface {
    std::string private_key;
    std::vector<std::string> addresses;
    std::uint16_t listen_port{0};
    std::vector<std::string> dns;
    std::uint16_t mtu{1280};
    std::string table;
    std::optional<std::uint32_t> fwmark;
    std::optional<std::uint16_t> jc;
    std::optional<std::uint16_t> jmin;
    std::optional<std::uint16_t> jmax;
    std::optional<std::uint16_t> s1;
    std::optional<std::uint16_t> s2;
    std::optional<std::uint16_t> s3;
    std::optional<std::uint16_t> s4;
    std::array<bool, 4> padding_below_min{};
    std::optional<Uint32Range> h1;
    std::optional<Uint32Range> h2;
    std::optional<Uint32Range> h3;
    std::optional<Uint32Range> h4;
    std::optional<std::string> i1;
    std::optional<std::string> i2;
    std::optional<std::string> i3;
    std::optional<std::string> i4;
    std::optional<std::string> i5;
    std::optional<std::string> header_protection_key;
    std::optional<Uint16Range> content_padding_addition;
    std::optional<Uint16Range> rekey_after_time;
    std::optional<Uint16Range> rekey_timeout;
    std::optional<Uint16Range> reject_after_time;
    std::optional<Uint16Range> keepalive_timeout;
    std::optional<Uint16Range> max_handshake_attempts;
    std::optional<bool> random_trailers;
    std::optional<bool> disable_cookies;
};

struct AwgPeer {
    std::string public_key;
    std::optional<std::string> preshared_key;
    std::vector<std::string> allowed_ips;
    std::string endpoint;
    std::optional<Uint16Range> persistent_keepalive;
    std::optional<bool> advanced_security;
};

struct PolicyConfig {
    SplitMode split_mode{SplitMode::AllTraffic};
    bool kill_switch{false};
    bool auto_home_horizon{false};
    std::string bootstrap_dns;
    std::vector<std::string> split_routes;
    std::vector<std::string> split_apps;
};

struct SendPayloadSpec {
    std::string endpoint;
    std::string protocol{"udp"};
    std::uint32_t timeout_ms{1000};
    std::string payload;
    std::string expected_response;
    bool operator==(const SendPayloadSpec&) const noexcept = default;
};

struct AwgProfile {
    std::string name;
    AwgInterface interface;
    std::vector<AwgPeer> peers;
    PolicyConfig policy;
    std::vector<SendPayloadSpec> send_payload;
    std::string cascade_endpoint;
    std::uint16_t cascade_port{0};

    ProtocolVersion detected_version() const noexcept;
    bool requires_awg2_container() const noexcept;
};

struct ParseOptions {
    bool kernel_mode{true};
    bool reject_packet_loss_combo{true};
    bool allow_server_hooks{false};
    bool awg_go_cps_strict{false};
};

bool is_valid_utf8(std::string_view text) noexcept;
bool is_valid_wg_key_base64(std::string_view key) noexcept;
std::optional<std::array<std::uint8_t, 32>> decode_wg_key_base64(std::string_view key) noexcept;
std::string encode_wg_key_base64(std::span<const std::uint8_t, 32> bytes);
std::optional<std::string> wg_key_base64_to_hex(std::string_view key);

Result<std::vector<CpsTag>> parse_cps_tags(std::string_view expr);
std::size_t cps_decoded_byte_length(std::span<const CpsTag> tags) noexcept;
bool cps_contains_counter_tag(std::span<const CpsTag> tags) noexcept;
Status validate_cps_expressions(const AwgInterface& iface, bool awg_go_cps_strict = false);
bool has_awg31_packet_loss_combo(const AwgProfile& profile) noexcept;

Result<AwgProfile> parse_conf(std::string_view conf_text, const ParseOptions& opts = {});
std::vector<ValidationError> validate_profile(const AwgProfile& profile, const ParseOptions& opts = {});
std::string to_conf(const AwgProfile& profile);
Result<std::string> to_router_normalized_conf(const AwgProfile& profile);
Result<AwgDeviceUapi> to_awg_device_uapi(const AwgProfile& profile);

std::string to_string(SplitMode mode);
std::string policyd_mode_from_split_mode(SplitMode mode);
std::optional<SplitMode> split_mode_from_string(std::string_view text) noexcept;
std::string to_string(ProtocolVersion version);

}  // namespace awgcore::awg
