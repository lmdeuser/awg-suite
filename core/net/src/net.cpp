#include "net/net.hpp"

namespace awgcore::net {
SocketGuard::SocketGuard(ports::IProtectFd& protect) noexcept : protect_(protect) {}
bool SocketGuard::bind_uplink(int fd, std::uint64_t net_handle) noexcept {
    if (fd < 0 || net_handle == 0) return false;
    return protect_.protect_and_bind(fd, net_handle);
}
}  // namespace awgcore::net
