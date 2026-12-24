#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace awgcore::ports {
class IFeedSource {
public:
    virtual ~IFeedSource() = default;
    virtual std::size_t read_feed(std::string_view id, std::span<std::uint8_t> out) noexcept = 0;
};
}  // namespace awgcore::ports
