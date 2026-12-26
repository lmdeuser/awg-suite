#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_async_resolver.hpp"
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_decider.hpp"
#include "filter/filter.hpp"
#include "policy/kill_switch.hpp"
#include "policy/policy.hpp"
#include "resolver/doh_list.hpp"

namespace awgcore::service {

class MutablePolicyDecider final : public ports::IDecider {
public:
    MutablePolicyDecider() noexcept;
    explicit MutablePolicyDecider(policy::Rules rules) noexcept;
    void update_rules(policy::Rules rules);
    bool configure_from_json(std::string_view json_text);
    bool apply_policy_files(
        std::string_view policy_conf,
        std::string_view direct_exceptions_conf,
        std::string_view app_split_conf,
        std::string_view split_mode,
        std::string_view split_routes_text,
        bool tunnel_active,
        bool horizon_trusted,
        bool horizon_standby_home_gateway,
        const std::function<std::optional<std::int32_t>(std::string_view)>& lookup_uid,
        std::string* error_out = nullptr);
    policy::Rules snapshot_rules() const;
    bool has_app_rules() const noexcept;
    std::size_t ru_interval_count() const noexcept;
    std::size_t doh_endpoint_count() const noexcept;
    bool block_client_doh() const noexcept;
    void set_horizon_trusted(bool trusted);
    void set_horizon_state(bool trusted, std::string_view local_zone,
                           const std::vector<std::string>& local_dns_servers);
    void set_block_client_doh(bool enabled) noexcept;
    void set_pause_passthrough(bool enabled) noexcept;
    void set_pause_until_mono_ms(std::int64_t deadline_mono_ms, const ports::IClock* clock = nullptr) noexcept;
    bool is_pause_active() const noexcept;
    void set_firewall_rules(std::vector<policy::AppFirewallRule> rules);
    void set_net_transport(policy::NetTransport transport) noexcept;
    std::size_t firewall_rule_count() const noexcept;
    std::size_t set_ru_intervals(std::vector<policy::IpInterval> intervals);
    std::string auto_ru_domains_json() const;
    bool should_resolve_direct(std::string_view qname) const noexcept;
    void learn_answer(std::string_view qname, std::span<const std::uint8_t> reply_wire);
    std::string explain_json(std::string_view domain_or_ip, std::uint16_t dst_port,
                             ports::Proto proto, std::int32_t uid,
                             const filter::DnsFilterEngine* filter = nullptr) const;
    ports::Decision decide(const ports::FlowKey& flow) const noexcept override;
private:
    mutable std::mutex mtx_;
    policy::Rules rules_;
    std::vector<policy::IpInterval> ru_intervals_;
    resolver::DohEndpointSet doh_set_;
    bool block_client_doh_{false};
    bool ru_bypass_enabled_{true};
    std::int64_t pause_until_mono_ms_{0};
    const ports::IClock* pause_clock_{nullptr};
    policy::NetTransport net_transport_{policy::NetTransport::Other};
    std::vector<policy::AppFirewallRule> firewall_rules_;
    std::string horizon_local_zone_;
    std::shared_ptr<const policy::PolicyEngine> engine_;
};

class FilteredAsyncResolver final : public ports::IAsyncResolver {
public:
    FilteredAsyncResolver(ports::IAsyncResolver& upstream, filter::DnsFilterEngine& filter,
                          ports::IClock& clock, MutablePolicyDecider* policy = nullptr,
                          std::uint32_t block_ttl = 60) noexcept;
    ~FilteredAsyncResolver() override;
    bool resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept override;
private:
    ports::IAsyncResolver& upstream_;
    filter::DnsFilterEngine& filter_;
    ports::IClock& clock_;
    MutablePolicyDecider* policy_{nullptr};
    std::uint32_t block_ttl_{60};
    std::shared_ptr<int> alive_{std::make_shared<int>(1)};
};

}  // namespace awgcore::service
