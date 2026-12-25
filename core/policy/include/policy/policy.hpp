#pragma once
#include "awgcore/ports/i_decider.hpp"
#include <span>
#include <string>
#include <vector>

namespace awgcore::policy {
struct Network {
    std::uint32_t base, mask;
    bool contains(std::uint32_t ip) const noexcept { return (ip & mask) == base; }
};
struct IpInterval {
    std::uint32_t first, last;
};
struct AppRule { std::int32_t uid; ports::Direction direction; };
struct DomainRule { std::string suffix; ports::Direction direction; bool operator==(const DomainRule&) const = default; };

std::vector<IpInterval> coalesce_intervals(std::vector<IpInterval> raw);
std::vector<IpInterval> coalesce_networks(const std::vector<Network>& nets);
bool contains_interval(const std::vector<IpInterval>& sorted, std::uint32_t ip) noexcept;
std::vector<IpInterval> parse_packed_ru_intervals(std::span<const std::uint8_t> bytes);

// Addresses and masks use host order. Callers supply the effective mode and
// resolved UID scopes. No DNS lookups or filesystem reads on the packet path.
struct Rules {
    bool tunnel_active{}, kill_switch{}, bypass_lan{true}, trusted_horizon{}, ru_tld_bypass{};
    bool default_vpn{true};
    std::vector<std::uint32_t> horizon_dns, wan_dot, tunnel_dns;
    std::vector<Network> local, vpn_override, profile_split, direct;
    std::vector<IpInterval> direct_intervals;
    std::vector<AppRule> apps;
    std::vector<DomainRule> domains;
    std::vector<std::uint32_t> vpn_ips, direct_ips, ru_ips;
    std::vector<std::string> auto_ru_domains;
    void learn(std::string_view qname, std::uint32_t address);
};

class PolicyEngine final : public ports::IDecider {
public:
    PolicyEngine(bool tunnel_active, bool kill_switch) noexcept;
    explicit PolicyEngine(Rules rules) noexcept;
    ports::Decision decide(const ports::FlowKey& flow) const noexcept override;
private:
    Rules rules_;
    std::vector<IpInterval> direct_iv_;
};
}  // namespace awgcore::policy
