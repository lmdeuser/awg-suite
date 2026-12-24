#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include "awgcore/ports/i_feed_source.hpp"

namespace awgcore::feed {
struct AdblockFeedValidation {
    bool ok{false};
    std::size_t valid_rules{0};
    std::size_t allow_rules{0};
    int ratio_pct{0};
    std::string error;
};

AdblockFeedValidation validate_adblock_feed(
    std::string_view candidate,
    std::size_t previous_valid_rules = 0,
    int min_ratio_pct = 50,
    std::size_t min_rules = 5) noexcept;

class FeedLoader {
public:
    explicit FeedLoader(ports::IFeedSource& source) noexcept;
    std::size_t refresh(std::string_view id, std::span<std::uint8_t> buf) noexcept;
private:
    ports::IFeedSource& source_;
};
}  // namespace awgcore::feed
