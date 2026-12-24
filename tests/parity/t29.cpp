#include "t29.hpp"
#include "policy/policy.hpp"
#include <iterator>
#include <utility>

namespace awgcore::parity {
namespace {
using ports::Direction;
struct Range { std::uint32_t base, mask; };
struct Case {
    const char* id;
    std::uint32_t ip;
    std::uint16_t port;
    std::int32_t uid;
    bool tcp;
    const char* qname;
    bool active, kill, lan, trusted, ru_tld, default_vpn;
    std::uint32_t horizon, upstream, tunnel;
    Range local, override_net, profile, direct;
    std::int32_t app_uid;
    bool app_vpn;
    const char* domain;
    bool domain_vpn;
    Direction expected;
    const char* rule;
};
#include "t29.inc"

ports::Decision decide(const Case& c) {
    policy::Rules rules;
    rules.tunnel_active = c.active;
    rules.kill_switch = c.kill;
    rules.default_vpn = c.default_vpn;
    rules.bypass_lan = c.lan;
    rules.trusted_horizon = c.trusted;
    rules.ru_tld_bypass = c.ru_tld;
    if (c.horizon) rules.horizon_dns.push_back(c.horizon);
    if (c.upstream) rules.wan_dot.push_back(c.upstream);
    if (c.tunnel) rules.tunnel_dns.push_back(c.tunnel);
    if (c.local.mask) rules.local.push_back({c.local.base, c.local.mask});
    if (c.override_net.mask) rules.vpn_override.push_back({c.override_net.base, c.override_net.mask});
    if (c.profile.mask) rules.profile_split.push_back({c.profile.base, c.profile.mask});
    if (c.direct.mask) rules.direct.push_back({c.direct.base, c.direct.mask});
    if (c.app_uid >= 0) rules.apps.push_back({c.app_uid, c.app_vpn ? Direction::Vpn : Direction::Direct});
    if (*c.domain) rules.domains.push_back({c.domain, c.domain_vpn ? Direction::Vpn : Direction::Direct});
    if (*c.qname) rules.learn(c.qname, c.ip);
    policy::PolicyEngine engine(std::move(rules));
    return engine.decide({c.ip, c.port, c.tcp ? ports::Proto::Tcp : ports::Proto::Udp, c.uid});
}
}  // namespace

std::string replay() {
    std::size_t passed = 0;
    std::string first;
    for (const auto& c : cases) {
        const auto result = decide(c);
        if (result.dir == c.expected && result.rule == c.rule) ++passed;
        else if (first.empty()) first = std::string(c.id) + " got " + std::string(result.rule);
    }
    const auto score = std::to_string(passed) + "/" + std::to_string(std::size(cases));
    return first.empty() ? score + ":" + digest : "FAIL " + score + " " + first;
}
}  // namespace awgcore::parity
