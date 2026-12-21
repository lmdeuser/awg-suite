#pragma once
#include <cstdint>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"

namespace awgcore::horizon {
class HorizonMonitor {
public:
    HorizonMonitor(ports::IProtectFd& protect, ports::IClock& clock) noexcept;
    bool probe(int fd, std::uint64_t net_handle, bool spki_matched) noexcept;
    bool is_trusted() const noexcept;
    std::int64_t last_probe_ms() const noexcept;
private:
    ports::IProtectFd& protect_;
    ports::IClock& clock_;
    bool trusted_{false};
    std::int64_t last_ms_{0};
};
}  // namespace awgcore::horizon
