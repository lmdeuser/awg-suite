#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_async_resolver.hpp"
#include "awgcore/ports/i_decider.hpp"
#include "awgcore/ports/i_mss_clamper.hpp"
#include "awgcore/ports/i_packet_sink.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_tunnel_stream.hpp"
#include "awgcore/ports/types.hpp"

namespace awgcore::netstack {

class FlowRouter {
public:
    FlowRouter(ports::IDecider& decider, ports::IPacketSink& vpn_sink, ports::IPacketSink& direct_sink) noexcept;
    ports::Direction route_packet(const ports::FlowKey& flow, std::span<const std::uint8_t> pkt) noexcept;
private:
    ports::IDecider& decider_;
    ports::IPacketSink& vpn_sink_;
    ports::IPacketSink& direct_sink_;
};

struct NetstackStats {
    std::uint64_t vpn_tx_packets{0};
    std::uint64_t vpn_rx_packets{0};
    std::uint64_t local_dns_udp{0};
    std::uint64_t local_dns_tcp{0};
    std::uint64_t direct_tcp_flows{0};
    std::uint64_t direct_udp_flows{0};
    std::uint64_t direct_icmp_echo{0};
    std::uint64_t direct_evictions{0};
    std::uint64_t blocked_packets{0};
    std::uint64_t dropped_ipv6{0};
    std::uint64_t dropped_malformed{0};
    std::uint64_t tunnel_streams_opened{0};
};

struct PollFdEntry {
    int fd{-1};
    bool want_read{false};
    bool want_write{false};
};

class TunBridge final : public ports::ITunnelStreamTransport {
public:
    using PostFn = std::function<bool(std::function<void()>)>;
    using UidResolverFn = std::function<std::int32_t(
        std::uint8_t proto,
        std::uint32_t src_ip,
        std::uint16_t src_port,
        std::uint32_t dst_ip,
        std::uint16_t dst_port)>;

    TunBridge(ports::NetstackConfig cfg,
              ports::IDecider& decider,
              ports::IPacketSink& tun_sink,
              ports::IPacketSink& vpn_sink,
              ports::IProtectFd& protect,
              ports::IMssClamper& mss_clamper,
              ports::IAsyncResolver& resolver) noexcept;
    ~TunBridge() override;

    TunBridge(const TunBridge&) = delete;
    TunBridge& operator=(const TunBridge&) = delete;

    bool ok() const noexcept;
    void set_net_handle(std::uint64_t net_handle) noexcept;
    std::uint64_t net_handle() const noexcept;
    void set_cross_loop_dispatch(PostFn post_to_tun, PostFn post_to_listener) noexcept;
    void set_uid_resolver(UidResolverFn resolver) noexcept;

    void on_tun_packet(std::span<const std::uint8_t> pkt) noexcept;
    void on_tun_rx_from_vpn(std::span<const std::uint8_t> pkt) noexcept;
    std::uint32_t next_timeout_ms() const noexcept;
    void poll_timers() noexcept;
    void collect_poll_fds(std::vector<PollFdEntry>& out) const noexcept;
    void on_fd_event(int fd, bool readable, bool writable, bool err) noexcept;
    NetstackStats stats() const noexcept;

    std::unique_ptr<ports::ITunnelStream> open_tcp_stream(
        std::string_view ip, std::uint16_t port, ports::ITunnelStreamListener& listener) noexcept override;

    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace awgcore::netstack
