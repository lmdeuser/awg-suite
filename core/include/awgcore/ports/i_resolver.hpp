#pragma once
#include <cstddef>
#include <cstdint>
#include <span>

namespace awgcore::ports {
class IResolver {
public:
    virtual ~IResolver() = default;
    virtual std::size_t resolve_wire(std::span<const std::uint8_t> query, std::span<std::uint8_t> reply) noexcept = 0;
};
}  // namespace awgcore::ports
