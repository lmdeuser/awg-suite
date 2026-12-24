#pragma once
#include "awgcore/ports/types.hpp"

namespace awgcore::ports {
class IStatusSink {
public:
    virtual ~IStatusSink() = default;
    virtual void publish(const StatusSnapshot& snap) noexcept = 0;
};
}  // namespace awgcore::ports
