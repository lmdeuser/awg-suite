#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include "policy/policy.hpp"

namespace awgcore::ctrl {

struct DnsExplainInput {
    std::string_view domain;
    std::string_view default_mode{"vpn"};
    bool dot_enabled{true};
    bool tunnel_active{false};
    bool ru_tld_bypass_active{false};
    bool horizon_trusted{false};
    bool horizon_standby_home_gateway{false};
    std::string_view horizon_local_zone;
    std::vector<std::string> horizon_local_dns;
    std::vector<std::string> horizon_sealed_zones;
    std::vector<std::string> split_dns_domains;
    std::vector<std::string> split_dns_upstreams;
    std::vector<std::string> tunnel_dns;
    std::vector<std::string> root_dot_upstreams;
    std::vector<std::string> direct_domains;
    std::vector<std::string> vpn_domains;
};

struct DnsExplainResult {
    std::string zone;
    std::string matched_zone;
    std::string egress;
    std::vector<std::string> upstreams;
    std::string dns_nft_direction{"none"};
    std::string dns_nft_matched_domain;
};

struct PolicyDecisionExplain {
    std::string target;
    std::string direction;
    std::string matched_rule;
    bool is_ip{false};
    bool tunnel_active{false};
    DnsExplainResult dns;
};

struct AuditSnapshot {
    bool tunnel_active{false};
    bool kill_switch{false};
    bool ru_bypass_enabled{false};
    bool disable_ipv6{true};
    bool block_client_doh{false};
    std::size_t ru_intervals_count{0};
    std::size_t doh_endpoints_count{0};
    bool resolver_ok{true};
    bool root_key_writable{true};
    bool ipv6_blocked{true};
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
};

DnsExplainResult explain_dns_domain(const DnsExplainInput& in);

PolicyDecisionExplain evaluate_policy_decision(
    std::string_view target,
    const policy::PolicyEngine& engine,
    const DnsExplainInput& dns_ctx,
    std::uint16_t dst_port = 443,
    ports::Proto proto = ports::Proto::Tcp,
    std::int32_t uid = -1);

std::string render_explain_json(const PolicyDecisionExplain& exp);
std::string render_audit_json(const AuditSnapshot& snap);

}  // namespace awgcore::ctrl
