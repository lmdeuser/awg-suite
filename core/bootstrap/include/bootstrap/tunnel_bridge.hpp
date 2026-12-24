#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_tunnel_stream.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/unbound_ctx.hpp"

namespace awgcore::bootstrap {
class DirectContextFactory { public:
    static std::unique_ptr<resolver::UnboundEventContext> create(resolver::EventLoop& loop, resolver::CacheProfile profile, bool disable_ipv6, ports::IProtectFd& protect_fd, std::uint64_t net_handle) noexcept;
};
class LoopbackTunnelBridge { public:
    static constexpr std::size_t kMaxStreams = 64, kMaxStreamBuf = 65536;
    static constexpr std::uint32_t kDefaultConnectTimeoutMs = 5000, kDefaultIdleTimeoutMs = 30000;
    LoopbackTunnelBridge(resolver::EventLoop& loop, ports::ITunnelStreamTransport& transport, std::string upstream_ip, std::uint16_t upstream_port, std::uint32_t connect_timeout_ms = kDefaultConnectTimeoutMs, std::uint32_t idle_timeout_ms = kDefaultIdleTimeoutMs) noexcept;
    ~LoopbackTunnelBridge() noexcept;
    LoopbackTunnelBridge(const LoopbackTunnelBridge&) = delete; LoopbackTunnelBridge& operator=(const LoopbackTunnelBridge&) = delete;
    bool ok() const noexcept; std::uint16_t listen_port() const noexcept; std::size_t active_streams() const noexcept; std::uint64_t rejected_over_cap() const noexcept;
    std::string forward_addr(std::string_view tls_sni = {}) const;
    static std::unique_ptr<resolver::UnboundEventContext> create_tunnel_context(resolver::EventLoop& loop, resolver::CacheProfile profile, bool disable_ipv6) noexcept;
private: struct Impl; Impl* impl_{nullptr};
};
}  // namespace awgcore::bootstrap
