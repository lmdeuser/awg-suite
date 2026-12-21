#pragma once
#include <cstdint>

namespace awgcore::ports {
class IClock {
public:
    virtual ~IClock() = default;
    virtual std::int64_t monotonic_ms() const noexcept = 0;
    virtual std::int64_t boottime_ms() const noexcept = 0;
    virtual std::int64_t realtime_ms() const noexcept { return 0; }
};
}  // namespace awgcore::ports
