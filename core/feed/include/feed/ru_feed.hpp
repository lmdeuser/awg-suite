#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::feed {

constexpr std::size_t kRuFeedMaxBytes = 16U * 1024U * 1024U;
constexpr std::size_t kRuFeedMinPrefixes = 1000U;
constexpr int kRuFeedMinPrefixLen = 8;
constexpr int kRuFeedMaxPrefixLen = 32;

struct UrlValidationResult {
    bool ok{false};
    std::string normalized;
    std::string error;
};

struct RuInterval {
    std::uint32_t first{0};
    std::uint32_t last{0};
};

struct RuParseResult {
    bool ok{false};
    std::vector<std::string> cidrs;
    std::vector<RuInterval> intervals;
    std::string error;
};

struct RuPublishResult {
    bool ok{false};
    std::size_t base_count{0};
    std::size_t merged_count{0};
    std::size_t vpn_override_count{0};
    std::string old_sha256;
    std::string new_sha256;
    std::vector<std::uint8_t> packed_merged_intervals;
    std::string error;
};

struct RuRollbackResult {
    bool ok{false};
    std::string previous_sha256;
    std::string restored_sha256;
    std::vector<std::uint8_t> packed_intervals;
    std::string error;
};

UrlValidationResult validate_ru_feed_url(std::string_view url);
std::string sha256_hex(std::span<const std::uint8_t> data);

RuParseResult parse_and_validate_ru_prefixes(
    std::string_view raw_bytes,
    std::size_t min_prefixes = kRuFeedMinPrefixes);

RuPublishResult publish_ru_prefixes(
    std::string_view raw_zone_bytes,
    std::string_view direct_exceptions_conf,
    std::string_view state_dir,
    std::size_t min_prefixes = kRuFeedMinPrefixes);

RuRollbackResult rollback_ru_table(
    std::string_view state_dir,
    std::string_view expected_sha256,
    std::string_view direct_exceptions_conf = {});

}  // namespace awgcore::feed
