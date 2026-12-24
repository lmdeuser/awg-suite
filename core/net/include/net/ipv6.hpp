#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <string_view>

namespace awgcore::net {
enum class Ipv6GuardProto : std::uint8_t { Tcp, Udp, Other };
enum class Ipv6GuardAction : std::uint8_t { Allow, RejectTcpRst, RejectIcmpv6NoRoute };

struct Ipv6FlowKey {
    Ipv6GuardProto proto{Ipv6GuardProto::Udp};
    std::array<std::uint8_t, 16> dst_ipv6{};
    std::uint16_t dst_port{0};
    bool is_protected_own_socket{false};
};

struct Ipv6GuardConfig {
    bool disable_ipv6{true};
    bool tunnel_active{false};
    bool tunnel_has_v6{false};
};

bool is_loopback_ipv6(const std::array<std::uint8_t, 16>& addr) noexcept;
Ipv6GuardAction evaluate_ipv6_guard(const Ipv6FlowKey& flow, const Ipv6GuardConfig& cfg) noexcept;
bool validate_tun_builder_no_global_v6(std::span<const std::string_view> tun_addrs,
                                       std::span<const std::string_view> tun_routes,
                                       const Ipv6GuardConfig& cfg) noexcept;
}  // namespace awgcore::net
