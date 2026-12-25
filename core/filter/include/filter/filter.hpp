#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_feed_source.hpp"

namespace awgcore::filter {
class FilterEngine {
public:
    explicit FilterEngine(ports::IFeedSource& feeds) noexcept;
    std::size_t load_ruleset(std::string_view id, std::span<std::uint8_t> scratch) noexcept;
    bool is_loaded() const noexcept;
private:
    ports::IFeedSource& feeds_;
    std::size_t loaded_bytes_{0};
};

enum class FilterAction : std::uint8_t {
    Allow,
    Block,
    Rewrite,
};

struct RewriteRr {
    std::uint16_t rrtype{0};
    std::uint32_t ttl{60};
    std::string value;
};

struct FilterDecision {
    FilterAction action{FilterAction::Allow};
    std::int32_t filter_id{0};
    std::string rule_text;
    std::uint16_t rcode{0};
    std::optional<std::string> rewrite_cname;
    std::vector<RewriteRr> rewrite_rrs;

    bool is_blocked() const noexcept { return action == FilterAction::Block; }
    bool is_rewritten() const noexcept { return action == FilterAction::Rewrite; }
};

struct DnsLogEntry {
    std::int64_t ts_ms{0};
    std::string qname;
    std::uint16_t qtype{0};
    FilterAction action{FilterAction::Allow};
    std::string rule_text;
    std::string source;
    std::uint32_t elapsed_us{0};
};

struct FilterStats {
    std::uint64_t total_queries{0};
    std::uint64_t blocked_today{0};
    std::uint64_t allowed_today{0};
    std::uint64_t rewritten_today{0};
    std::size_t loaded_rules{0};
    std::array<std::uint64_t, 24> hourly_blocked{};
};

class DnsFilterEngine {
public:
    DnsFilterEngine() noexcept;
    ~DnsFilterEngine() noexcept;
    DnsFilterEngine(const DnsFilterEngine&) = delete;
    DnsFilterEngine& operator=(const DnsFilterEngine&) = delete;
    DnsFilterEngine(DnsFilterEngine&&) noexcept;
    DnsFilterEngine& operator=(DnsFilterEngine&&) noexcept;

    bool load_rules(std::string_view default_rules,
                    std::string_view user_rules = {},
                    std::string_view extra_rules = {}) noexcept;
    void set_enabled(bool enabled) noexcept;
    bool enabled() const noexcept;

    FilterDecision evaluate_query(std::string_view qname, std::uint16_t qtype) const noexcept;
    FilterDecision evaluate_cname_chain(std::span<const std::string> cnames, std::uint16_t qtype) const noexcept;

    static std::vector<std::uint8_t> build_block_reply(
        std::span<const std::uint8_t> query_wire,
        std::uint32_t ttl = 60) noexcept;
    static std::vector<std::uint8_t> build_rewrite_reply(
        std::span<const std::uint8_t> query_wire,
        const FilterDecision& decision) noexcept;
    static std::vector<std::uint8_t> build_cname_target_query(
        std::span<const std::uint8_t> query_wire,
        std::string_view target_cname) noexcept;
    static std::vector<std::uint8_t> merge_cname_rewrite_reply(
        std::span<const std::uint8_t> query_wire,
        std::string_view target_cname,
        std::span<const std::uint8_t> target_reply_wire,
        std::uint32_t ttl = 60) noexcept;
    static std::vector<std::string> extract_response_cnames(
        std::span<const std::uint8_t> reply_wire) noexcept;

    void record_query(std::string_view qname,
                      std::uint16_t qtype,
                      const FilterDecision& decision,
                      std::uint32_t elapsed_us,
                      std::int64_t ts_ms,
                      int hour_0_23) noexcept;
    FilterStats stats() const noexcept;
    std::string stats_json() const;
    std::string recent_log_json(std::size_t max_entries = 128) const;
    void clear_volatile_stats() noexcept;
    static std::string make_user_rule(std::string_view qname, bool block) noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}  // namespace awgcore::filter
