#pragma once
#include <cstdint>

namespace awgcore::ports {
class IProtectFd {
public:
    virtual ~IProtectFd() = default;
    virtual bool protect_and_bind(int fd, std::uint64_t net_handle) noexcept = 0;
};
}  // namespace awgcore::ports
