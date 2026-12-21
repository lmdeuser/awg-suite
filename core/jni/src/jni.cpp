#include "jni/jni.hpp"

namespace awgcore::jni {
JniFacade::JniFacade(ports::IProtectFd& protect) noexcept : protect_(protect) {}
int JniFacade::abi_version() const noexcept { return 1; }
bool JniFacade::protect_socket(int fd, std::uint64_t net_handle) noexcept {
    return fd >= 0 && protect_.protect_and_bind(fd, net_handle);
}
}  // namespace awgcore::jni
