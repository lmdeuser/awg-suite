#pragma once
#include <cstdint>
#include <span>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "horizon/probe.hpp"

namespace awgcore::horizon {

class HorizonMonitor {
public:
    HorizonMonitor(ports::IProtectFd& protect, ports::IClock& clock) noexcept;
    bool probe(int fd, std::uint64_t net_handle, bool spki_matched) noexcept;
    HorizonEvaluation evaluate(
        std::span<const HorizonProfile> profiles,
        std::span<const UplinkSnapshot> uplinks,
        std::uint64_t net_handle,
        bool auto_home_horizon,
        int timeout_ms = kHorizonProbeTimeoutMs);
    const HorizonEvaluation& last_evaluation() const noexcept;
    bool is_trusted() const noexcept;
    bool is_standby_home_gateway() const noexcept;
    std::int64_t last_probe_ms() const noexcept;

private:
    ports::IProtectFd& protect_;
    ports::IClock& clock_;
    bool trusted_{false};
    HorizonEvaluation last_eval_{};
    std::int64_t last_ms_{0};
};

}  // namespace awgcore::horizon
