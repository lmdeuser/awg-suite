#include "horizon/horizon.hpp"

namespace awgcore::horizon {
HorizonMonitor::HorizonMonitor(ports::IProtectFd& protect, ports::IClock& clock) noexcept
    : protect_(protect), clock_(clock) {}
bool HorizonMonitor::probe(int fd, std::uint64_t net_handle, bool spki_matched) noexcept {
    last_ms_ = clock_.monotonic_ms();
    if (fd < 0 || !protect_.protect_and_bind(fd, net_handle)) {
        trusted_ = false;
        return false;
    }
    trusted_ = spki_matched;
    return trusted_;
}
bool HorizonMonitor::is_trusted() const noexcept { return trusted_; }
std::int64_t HorizonMonitor::last_probe_ms() const noexcept { return last_ms_; }
}  // namespace awgcore::horizon
