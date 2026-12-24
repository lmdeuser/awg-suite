#pragma once
#include <cstdint>
#include <span>

namespace awgcore::ports {
class IRng {
public:
    virtual ~IRng() = default;
    virtual std::uint64_t next_u64() noexcept = 0;
    virtual void fill_bytes(std::span<std::uint8_t> out) noexcept = 0;
};
}  // namespace awgcore::ports
