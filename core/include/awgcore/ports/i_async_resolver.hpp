#pragma once
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

namespace awgcore::ports {
class IAsyncResolver {
public:
    virtual ~IAsyncResolver() = default;
    using WireCb = std::function<void(std::vector<std::uint8_t>)>;
    virtual bool resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept = 0;
};
}  // namespace awgcore::ports
