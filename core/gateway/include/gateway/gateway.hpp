#pragma once
#include <cstdint>
#include <span>
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_proto_sink.hpp"
#include "awgcore/ports/i_rng.hpp"

namespace awgcore::gateway {
class GatewayClient {
public:
    GatewayClient(ports::IProtectFd& protect, ports::IRng& rng, ports::IProtoSink& sink) noexcept;
    bool send_request(int fd, std::uint64_t net_handle, std::span<const std::uint8_t> body) noexcept;
    std::uint64_t last_req_id() const noexcept;
private:
    ports::IProtectFd& protect_;
    ports::IRng& rng_;
    ports::IProtoSink& sink_;
    std::uint64_t last_req_id_{0};
};
}  // namespace awgcore::gateway
