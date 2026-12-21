#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "resolver/doh_list.hpp"

namespace awgcore::resolver {
enum class GuardProto : std::uint8_t { Tcp, Udp };
enum class GuardAction : std::uint8_t { Allow, RejectTcpRst, RejectPortUnreachable };

struct FlowKey {
    GuardProto proto{GuardProto::Udp};
    std::uint32_t dst_ipv4_host{0};
    std::uint16_t dst_port{0};
    bool is_protected_own_socket{false};
};

struct GuardConfig {
    bool enforce_local_dns{true};
    bool block_wan_plaintext_dns{true};
    bool block_client_doh{true};
    bool canary_nxdomain{true};
    bool disable_ipv6{true};
    std::uint32_t tun_dns_ipv4_host{0x0AFF0001u};
    std::vector<std::uint32_t> horizon_lan_dns_hosts;
};

class UnboundEventContext;
GuardAction evaluate_dns_egress_guard(const FlowKey& flow, const GuardConfig& cfg, const DohEndpointSet& doh_set) noexcept;
bool apply_unbound_guards(UnboundEventContext& ctx, const GuardConfig& cfg) noexcept;
std::string render_unbound_guard_directives(const GuardConfig& cfg) noexcept;
}  // namespace awgcore::resolver
