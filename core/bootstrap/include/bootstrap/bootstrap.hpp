#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_resolver.hpp"

namespace awgcore::bootstrap {
class EndpointBootstrap {
public:
    EndpointBootstrap(ports::IProtectFd& protect, ports::IResolver& resolver) noexcept;
    std::size_t resolve_endpoint(int fd, std::uint64_t net_handle,
                                 std::span<const std::uint8_t> query,
                                 std::span<std::uint8_t> reply) noexcept;
private:
    ports::IProtectFd& protect_;
    ports::IResolver& resolver_;
};
}  // namespace awgcore::bootstrap
