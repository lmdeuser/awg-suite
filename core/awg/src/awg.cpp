#include "awg/awg.hpp"
#include <array>

namespace awgcore::awg {
TunnelSession::TunnelSession(ports::IProtectFd& protect, ports::IClock& clock,
                             ports::IRng& rng, ports::IProtoSink& sink) noexcept
    : protect_(protect), clock_(clock), rng_(rng), sink_(sink) {}
bool TunnelSession::start(int sock_fd, std::uint64_t net_handle) noexcept {
    if (sock_fd < 0 || !protect_.protect_and_bind(sock_fd, net_handle)) return false;
    started_ms_ = clock_.monotonic_ms();
    nonce_ = rng_.next_u64();
    std::array<std::uint8_t, 8> hdr{};
    for (std::size_t i = 0; i < hdr.size(); ++i) hdr[i] = static_cast<std::uint8_t>(nonce_ >> (i * 8U));
    return sink_.send_frame("awg_init", hdr);
}
std::int64_t TunnelSession::started_at_ms() const noexcept { return started_ms_; }
std::uint64_t TunnelSession::session_nonce() const noexcept { return nonce_; }
}  // namespace awgcore::awg
