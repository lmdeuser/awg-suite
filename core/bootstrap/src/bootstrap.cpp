#include "bootstrap/bootstrap.hpp"

namespace awgcore::bootstrap {
EndpointBootstrap::EndpointBootstrap(ports::IProtectFd& protect, ports::IResolver& resolver) noexcept
    : protect_(protect), resolver_(resolver) {}
std::size_t EndpointBootstrap::resolve_endpoint(int fd, std::uint64_t net_handle,
                                                std::span<const std::uint8_t> query,
                                                std::span<std::uint8_t> reply) noexcept {
    if (fd < 0 || !protect_.protect_and_bind(fd, net_handle)) return 0;
    return resolver_.resolve_wire(query, reply);
}
}  // namespace awgcore::bootstrap
