#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::resolver {
struct DotUpstream {
    std::string ip; std::optional<std::uint16_t> port{}; std::string tls_sni;
    bool is_ipv6() const noexcept { return ip.find(':') != std::string::npos; }
    bool is_dot() const noexcept { return !tls_sni.empty() || port == std::uint16_t{853}; }
    std::string to_unbound_addr() const;
    std::string to_plain_unbound_addr() const;
};
struct ForwardPlan {
    std::vector<std::string> root_dot_upstreams, tunnel_dns;
    bool tunnel_active{false}, tunnel_loopback_mode{false};
    std::uint16_t tunnel_loopback_port{0};
    bool disable_ipv6{false}, emit_aaaa_block{true}, dot_enabled{true}, dot_reachable{true};
    std::string tls_cert_bundle;
    bool horizon_trusted{false};
    std::string horizon_local_zone, horizon_root_fallback_gateway;
    std::vector<std::string> horizon_local_dns_servers, horizon_sealed_zones;
    std::vector<std::string> split_domains, split_upstreams;
};
std::optional<DotUpstream> parse_upstream_spec(std::string_view spec);
bool is_internal_tunnel_dns(std::string_view ip) noexcept;
std::vector<std::string> select_internal_tunnel_dns(
    const std::vector<std::string>& profile_dns_servers,
    const std::vector<std::string>& horizon_local_dns_servers, bool disable_ipv6 = false);
std::vector<DotUpstream> select_root_dot_upstreams(
    const std::vector<DotUpstream>& policy_root_dot, bool tunnel_active,
    std::string_view fallback_gateway, bool disable_ipv6 = false, bool dot_reachable = true);
std::string render_forward_config(const ForwardPlan& plan);
}  // namespace awgcore::resolver
