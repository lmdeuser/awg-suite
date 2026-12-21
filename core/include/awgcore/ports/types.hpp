#pragma once
#include <cstdint>
#include <string_view>

namespace awgcore::ports {
enum class Direction : std::uint8_t { Local, Direct, Vpn, Block };
enum class Proto : std::uint8_t { Tcp = 6, Udp = 17, Icmp = 1 };
enum class VpnPathState : std::uint8_t { InPath, Bypassed, DisabledByOperator, RolledBack, Down, Unknown };
struct FlowKey { std::uint32_t dst_ipv4{}; std::uint16_t dst_port{}; Proto proto{Proto::Tcp}; std::int32_t uid{-1}; };
struct Decision { Direction dir{Direction::Direct}; std::string_view rule{}; };
struct GeoPoint { double lat{}; double lon{}; double altitude_m{}; float accuracy_m{10.0f}; std::string_view country{}; };
struct StatusSnapshot { bool tunnel_active{false}; VpnPathState path_state{VpnPathState::Down}; std::string_view split_mode{"ru-bypass"}; std::uint32_t rule_count{0}; };
struct NetstackConfig {
    std::uint16_t mtu{1280};
    std::uint16_t mss_clamp{1240};
    std::uint32_t tun_ipv4_host{0x0AFF0002u};
    std::uint32_t dns_ipv4_host{0x0AFF0001u};
    std::uint16_t max_flows{512};
    std::uint16_t max_per_client_flows{32};
    std::uint64_t net_handle{0};
};
}  // namespace awgcore::ports
