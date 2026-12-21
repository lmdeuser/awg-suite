#include "service/service.hpp"

namespace awgcore::service {
ServiceStateMachine::ServiceStateMachine(ports::IStatusSink& status, ports::IClock& clock, ports::IDecider& decider) noexcept
    : status_(status), clock_(clock), decider_(decider) {}
bool ServiceStateMachine::activate(const ports::FlowKey& probe_flow) noexcept {
    last_ms_ = clock_.monotonic_ms();
    const auto d = decider_.decide(probe_flow);
    const bool in_path = (d.dir == ports::Direction::Vpn);
    ports::StatusSnapshot snap{};
    snap.tunnel_active = in_path;
    snap.path_state = in_path ? ports::VpnPathState::InPath : ports::VpnPathState::Bypassed;
    status_.publish(snap);
    return d.dir != ports::Direction::Block;
}
void ServiceStateMachine::deactivate() noexcept {
    last_ms_ = clock_.monotonic_ms();
    ports::StatusSnapshot snap{};
    snap.tunnel_active = false;
    snap.path_state = ports::VpnPathState::Down;
    status_.publish(snap);
}
std::int64_t ServiceStateMachine::last_transition_ms() const noexcept { return last_ms_; }
}  // namespace awgcore::service
