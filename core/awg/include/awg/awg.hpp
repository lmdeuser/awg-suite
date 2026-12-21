#pragma once
#include <cstdint>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_proto_sink.hpp"
#include "awgcore/ports/i_rng.hpp"

namespace awgcore::awg {
class TunnelSession {
public:
    TunnelSession(ports::IProtectFd& protect, ports::IClock& clock,
                  ports::IRng& rng, ports::IProtoSink& sink) noexcept;
    bool start(int sock_fd, std::uint64_t net_handle) noexcept;
    std::int64_t started_at_ms() const noexcept;
    std::uint64_t session_nonce() const noexcept;
private:
    ports::IProtectFd& protect_;
    ports::IClock& clock_;
    ports::IRng& rng_;
    ports::IProtoSink& sink_;
    std::int64_t started_ms_{0};
    std::uint64_t nonce_{0};
};
}  // namespace awgcore::awg
