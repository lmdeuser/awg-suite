#pragma once
#include "awgcore/ports/types.hpp"

namespace awgcore::ports {
class IDecider {
public:
    virtual ~IDecider() = default;
    virtual Decision decide(const FlowKey& flow) const noexcept = 0;
};
}  // namespace awgcore::ports
