#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::policy {

struct DotUpstream {
    std::string ip;
    std::optional<std::uint16_t> port;
    std::string tls_sni;
    bool is_dot() const noexcept { return !tls_sni.empty() || port == std::uint16_t{853}; }
    std::string to_unbound_addr() const;
};

struct PolicyConfig {
    std::string default_mode{"vpn"};
    bool kill_switch{false};
    bool auto_home_horizon{false};
    bool ru_bypass_enabled{false};
    bool ru_tld_bypass{false};
    bool dot_enabled{true};
    bool block_wan_plaintext_dns{true};
    bool disable_ipv6{false};
    bool enforce_local_dns{false};
    bool block_client_doh{false};
    std::string unbound_user{"unbound"};
    int mss_clamp{1240};
    int mtu{1280};
    bool always_on_required{false};
    bool fake_gps{false};
    std::string tether_mode{"off"};
    std::vector<std::string> trusted_ssids;
    std::string vpn_interface{"awg0"};
    std::string ru_feed_url{"https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"};
    bool adblock_enabled{false};
    std::vector<std::string> adblock_lists;
    std::string adblock_allowlist;
    std::vector<DotUpstream> root_dot_upstreams;
};

struct PolicyConfigResult {
    bool ok{false};
    PolicyConfig config;
    std::string error;
};

std::optional<DotUpstream> parse_upstream_spec(std::string_view raw, std::string* err = nullptr);
std::optional<std::string> validate_unbound_user(std::string_view raw, std::string* err = nullptr);
PolicyConfigResult parse_policy_conf(std::string_view text);

}  // namespace awgcore::policy
