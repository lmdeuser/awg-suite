#pragma once
#include <cstdint>
#include "awgcore/ports/i_protect_fd.hpp"

namespace awgcore::jni {
class JniFacade {
public:
    explicit JniFacade(ports::IProtectFd& protect) noexcept;
    int abi_version() const noexcept;
    bool protect_socket(int fd, std::uint64_t net_handle) noexcept;
private:
    ports::IProtectFd& protect_;
};
}  // namespace awgcore::jni
