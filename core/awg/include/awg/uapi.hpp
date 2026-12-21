#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_tunnel_iface.hpp"

namespace awgcore::awg {

struct Uint32Range {
    std::uint32_t lo{0};
    std::uint32_t hi{0};

    constexpr Uint32Range() noexcept = default;
    constexpr Uint32Range(std::uint32_t v) noexcept : lo(v), hi(v) {}
    constexpr Uint32Range(std::uint32_t l, std::uint32_t h) noexcept : lo(l), hi(h) {}

    constexpr bool operator==(const Uint32Range&) const noexcept = default;
    constexpr bool is_range() const noexcept { return lo != hi; }
    constexpr bool is_zero() const noexcept { return lo == 0 && hi == 0; }
    constexpr bool overlaps(const Uint32Range& other) const noexcept {
        return lo <= other.hi && other.lo <= hi;
    }
    static constexpr Uint32Range single(std::uint32_t v) noexcept { return Uint32Range{v, v}; }
    std::string to_uapi_string() const;
    std::string to_string() const { return to_uapi_string(); }
    static std::optional<Uint32Range> parse(std::string_view text);
};

struct AwgPeerUapi {
    std::string public_key_hex;
    std::string preshared_key_hex;
    std::string endpoint;
    std::string cascade_endpoint;
    std::uint16_t cascade_port{0};
    std::optional<Uint32Range> persistent_keepalive;
    bool replace_allowed_ips{true};
    std::vector<std::string> allowed_ips;
    // Stored for profile round-trip only; never emitted to amneziawg-go UAPI.
    bool advanced_security{false};
};

struct AwgDeviceUapi {
    std::string private_key_hex;
    std::uint16_t listen_port{0};
    bool replace_peers{true};
    std::optional<std::uint32_t> jc;
    std::optional<std::uint32_t> jmin;
    std::optional<std::uint32_t> jmax;
    std::optional<std::uint16_t> s1;
    std::optional<std::uint16_t> s2;
    std::optional<std::uint16_t> s3;
    std::optional<std::uint16_t> s4;
    std::optional<Uint32Range> h1;
    std::optional<Uint32Range> h2;
    std::optional<Uint32Range> h3;
    std::optional<Uint32Range> h4;
    std::array<std::string, 5> i_packets;
    std::string header_protection_key_hex;
    std::optional<Uint32Range> content_padding_addition;
    std::optional<Uint32Range> rekey_after_time;
    std::optional<Uint32Range> rekey_timeout;
    std::optional<Uint32Range> reject_after_time;
    std::optional<Uint32Range> keepalive_timeout;
    std::optional<Uint32Range> max_handshake_attempts;
    std::optional<bool> random_trailers;
    std::optional<bool> disable_cookies;
    std::vector<AwgPeerUapi> peers;
};

std::string serialize_uapi(const AwgDeviceUapi& dev);
std::string build_keepalive_update_uapi(std::string_view peer_public_key_hex, std::uint32_t interval_s);
bool parse_uapi_stats(std::string_view uapi_get, ports::IfaceStats& out) noexcept;

}  // namespace awgcore::awg
