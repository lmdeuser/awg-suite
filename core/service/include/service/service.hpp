#pragma once
#include <cstdint>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_decider.hpp"
#include "awgcore/ports/i_status_sink.hpp"

namespace awgcore::service {
class ServiceStateMachine {
public:
    ServiceStateMachine(ports::IStatusSink& status, ports::IClock& clock, ports::IDecider& decider) noexcept;
    bool activate(const ports::FlowKey& probe_flow) noexcept;
    void deactivate() noexcept;
    std::int64_t last_transition_ms() const noexcept;
private:
    ports::IStatusSink& status_;
    ports::IClock& clock_;
    ports::IDecider& decider_;
    std::int64_t last_ms_{0};
};
}  // namespace awgcore::service
