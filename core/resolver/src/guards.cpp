#include "resolver/guards.hpp"
#include <algorithm>
#ifdef AWG_HAS_UNBOUND
#include "resolver/unbound_ctx.hpp"
#endif

namespace awgcore::resolver {
namespace {
constexpr GuardAction reject_for(GuardProto proto) noexcept {
    return proto == GuardProto::Tcp ? GuardAction::RejectTcpRst : GuardAction::RejectPortUnreachable;
}
}  // namespace

GuardAction evaluate_dns_egress_guard(const FlowKey& flow, const GuardConfig& cfg, const DohEndpointSet& doh_set) noexcept {
    if ((flow.dst_ipv4_host & 0xFF000000U) == 0x7F000000U) return GuardAction::Allow;
    if (flow.is_protected_own_socket) return GuardAction::Allow;
    const bool is_dns_port = (flow.dst_port == 53U || flow.dst_port == 853U);
    if (is_dns_port) {
        if (flow.dst_ipv4_host == cfg.tun_dns_ipv4_host) return GuardAction::Allow;
        if (std::find(cfg.horizon_lan_dns_hosts.begin(), cfg.horizon_lan_dns_hosts.end(), flow.dst_ipv4_host) !=
            cfg.horizon_lan_dns_hosts.end()) {
            return GuardAction::Allow;
        }
        if (cfg.enforce_local_dns || cfg.block_wan_plaintext_dns) return reject_for(flow.proto);
    }
    if (flow.dst_port == 443U && cfg.block_client_doh && doh_set.contains(flow.dst_ipv4_host)) {
        return reject_for(flow.proto);
    }
    return GuardAction::Allow;
}

bool apply_unbound_guards(UnboundEventContext& ctx, const GuardConfig& cfg) noexcept {
#ifdef AWG_HAS_UNBOUND
    bool ok = true;
    if (cfg.disable_ipv6) ok = ctx.set_option("do-ip6:", "no") && ok;
    if (cfg.canary_nxdomain) ok = ctx.zone_add("use-application-dns.net.", "always_nxdomain") && ok;
    if (cfg.disable_ipv6) ok = ctx.zone_add(".", "block_aaaa") && ok;
    return ok;
#else
    (void)ctx; (void)cfg;
    return false;
#endif
}

std::string render_unbound_guard_directives(const GuardConfig& cfg) noexcept {
    std::string out;
    if (cfg.disable_ipv6) out += "    do-ip6: no\n    local-zone: \".\" block_aaaa\n";
    if (cfg.canary_nxdomain) out += "    local-zone: \"use-application-dns.net.\" always_nxdomain\n";
    return out;
}
}  // namespace awgcore::resolver
