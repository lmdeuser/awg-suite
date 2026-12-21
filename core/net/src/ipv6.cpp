#include "net/ipv6.hpp"
#include <arpa/inet.h>
#include <cstring>
#include <string>

namespace awgcore::net {
namespace {
bool parse_prefix(std::string_view s, unsigned max_pfx, unsigned& out) noexcept {
    if (s.empty() || s.size() > 3) return false;
    unsigned v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10U + static_cast<unsigned>(c - '0');
    }
    if (v > max_pfx) return false;
    out = v;
    return true;
}
bool validate_tun_token(std::string_view tok, bool block_non_loopback_v6) noexcept {
    if (tok.empty()) return false;
    const std::size_t slash = tok.find('/');
    const std::string_view host = tok.substr(0, slash);
    if (host.empty() || host.size() >= INET6_ADDRSTRLEN) return false;
    const std::string host_buf(host);
    if (host.find(':') != std::string_view::npos) {
        in6_addr a6{};
        if (::inet_pton(AF_INET6, host_buf.c_str(), &a6) != 1) return false;
        unsigned pfx = 128U;
        if (slash != std::string_view::npos && !parse_prefix(tok.substr(slash + 1), 128U, pfx)) return false;
        std::array<std::uint8_t, 16> bytes{};
        std::memcpy(bytes.data(), a6.s6_addr, 16);
        if (block_non_loopback_v6 && !(is_loopback_ipv6(bytes) && pfx == 128U)) return false;
        return true;
    }
    in_addr a4{};
    if (::inet_pton(AF_INET, host_buf.c_str(), &a4) != 1) return false;
    unsigned pfx = 32U;
    if (slash != std::string_view::npos && !parse_prefix(tok.substr(slash + 1), 32U, pfx)) return false;
    return true;
}
}  // namespace

bool is_loopback_ipv6(const std::array<std::uint8_t, 16>& addr) noexcept {
    for (std::size_t i = 0; i < 15; ++i) if (addr[i] != 0U) return false;
    return addr[15] == 1U;
}
Ipv6GuardAction evaluate_ipv6_guard(const Ipv6FlowKey& flow, const Ipv6GuardConfig& cfg) noexcept {
    if (is_loopback_ipv6(flow.dst_ipv6) || flow.is_protected_own_socket) return Ipv6GuardAction::Allow;
    if (cfg.disable_ipv6 || (cfg.tunnel_active && !cfg.tunnel_has_v6)) {
        return flow.proto == Ipv6GuardProto::Tcp ? Ipv6GuardAction::RejectTcpRst : Ipv6GuardAction::RejectIcmpv6NoRoute;
    }
    return Ipv6GuardAction::Allow;
}
bool validate_tun_builder_no_global_v6(std::span<const std::string_view> tun_addrs,
                                       std::span<const std::string_view> tun_routes,
                                       const Ipv6GuardConfig& cfg) noexcept {
    const bool block_v6 = cfg.disable_ipv6 || !cfg.tunnel_has_v6;
    for (std::string_view a : tun_addrs) if (!validate_tun_token(a, block_v6)) return false;
    for (std::string_view r : tun_routes) if (!validate_tun_token(r, block_v6)) return false;
    return true;
}
}  // namespace awgcore::net
