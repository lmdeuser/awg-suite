#include "gateway/gateway.hpp"

namespace awgcore::gateway {
GatewayClient::GatewayClient(ports::IProtectFd& protect, ports::IRng& rng, ports::IProtoSink& sink) noexcept
    : protect_(protect), rng_(rng), sink_(sink) {}
bool GatewayClient::send_request(int fd, std::uint64_t net_handle, std::span<const std::uint8_t> body) noexcept {
    if (fd < 0 || !protect_.protect_and_bind(fd, net_handle)) return false;
    last_req_id_ = rng_.next_u64();
    return sink_.send_frame("gw_req", body);
}
std::uint64_t GatewayClient::last_req_id() const noexcept { return last_req_id_; }
}  // namespace awgcore::gateway
