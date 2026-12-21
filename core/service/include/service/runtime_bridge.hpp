#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_async_resolver.hpp"
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_decider.hpp"
#include "filter/filter.hpp"
#include "policy/policy.hpp"
#include "resolver/doh_list.hpp"

namespace awgcore::service {

class MutablePolicyDecider final : public ports::IDecider {
public:
    MutablePolicyDecider() noexcept;
    explicit MutablePolicyDecider(policy::Rules rules) noexcept;
    void update_rules(policy::Rules rules);
    bool configure_from_json(std::string_view json_text);
    void set_horizon_trusted(bool trusted);
    void set_block_client_doh(bool enabled) noexcept;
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
