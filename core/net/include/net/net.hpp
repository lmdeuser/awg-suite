#pragma once
#include <cstdint>
#include "awgcore/ports/i_protect_fd.hpp"

namespace awgcore::net {
class SocketGuard {
public:
    explicit SocketGuard(ports::IProtectFd& protect) noexcept;
    bool bind_uplink(int fd, std::uint64_t net_handle) noexcept;
private:
    ports::IProtectFd& protect_;
};
}  // namespace awgcore::net
