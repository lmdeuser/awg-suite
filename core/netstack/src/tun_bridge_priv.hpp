#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string_view>
#include <vector>
#include "lwip/netif.h"
#include "netstack/netstack.hpp"

struct tcp_pcb;

namespace awgcore::netstack {

struct ParsedIpv4 {
    std::size_t ihl{0};
    std::size_t total_len{0};
    std::uint8_t proto{0};
    std::uint32_t src_ip{0};
    std::uint32_t dst_ip{0};
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint8_t tcp_flags{0};
    std::size_t l4_off{0};
    std::size_t payload_off{0};
    std::size_t payload_len{0};
};

bool parse_ipv4_packet(std::span<const std::uint8_t> pkt, ParsedIpv4& out) noexcept;
std::vector<std::uint8_t> build_ipv4_udp(std::uint32_t src_ip, std::uint16_t src_port,
                                         std::uint32_t dst_ip, std::uint16_t dst_port,
                                         std::span<const std::uint8_t> payload) noexcept;
std::vector<std::uint8_t> build_ipv4_tcp_rst(std::span<const std::uint8_t> orig_pkt, const ParsedIpv4& p) noexcept;
std::vector<std::uint8_t> build_ipv4_icmp_unreach(std::span<const std::uint8_t> orig_pkt,
                                                  const ParsedIpv4& p, std::uint8_t code) noexcept;
std::vector<std::uint8_t> build_ipv4_icmp_echo(std::uint32_t src_ip, std::uint32_t dst_ip,
                                               std::uint16_t icmp_id, std::span<const std::uint8_t> icmp_body) noexcept;
bool rewrite_ipv4_tcp_nat(std::span<std::uint8_t> pkt, std::size_t ihl,
                          std::uint32_t new_src_ip, std::uint16_t new_src_port,
                          std::uint32_t new_dst_ip, std::uint16_t new_dst_port) noexcept;

struct DirectTcpFlow {
    std::uint32_t orig_src_ip{0};
    std::uint16_t orig_src_port{0};
    std::uint32_t orig_dst_ip{0};
    std::uint16_t orig_dst_port{0};
    std::uint16_t nat_src_port{0};
    int fd{-1};
    tcp_pcb* pcb{nullptr};
    bool sock_connected{false};
    bool sock_eof{false};
    bool pcb_fin_rcvd{false};
    bool pcb_fin_sent{false};
    bool pcb_aborted{false};
    bool closing{false};
    std::size_t pending_recved{0};
    std::vector<std::uint8_t> to_sock;
    std::vector<std::uint8_t> to_lwip;
    std::int64_t last_active_ms{0};
};

struct DirectUdpFlow {
    std::uint32_t orig_src_ip{0};
    std::uint16_t orig_src_port{0};
    std::uint32_t orig_dst_ip{0};
    std::uint16_t orig_dst_port{0};
    int fd{-1};
    std::int64_t last_active_ms{0};
};

struct DirectIcmpFlow {
    std::uint32_t orig_src_ip{0};
    std::uint32_t orig_dst_ip{0};
    std::uint16_t orig_id{0};
    int fd{-1};
    std::int64_t last_active_ms{0};
};

struct LocalDnsTcpConn {
    tcp_pcb* pcb{nullptr};
    std::vector<std::uint8_t> rx_buf;
    std::vector<std::uint8_t> tx_buf;
    bool closing{false};
    bool client_eof{false};
    std::size_t pending_queries{0};
    TunBridge::Impl* owner{nullptr};
};

struct TunTcpStreamShared;

struct TunBridge::Impl {
    ports::NetstackConfig cfg;
    ports::IDecider& decider;
    ports::IPacketSink& tun_sink;
    ports::IPacketSink& vpn_sink;
    ports::IProtectFd& protect;
    ports::IMssClamper& mss_clamper;
    ports::IAsyncResolver& resolver;
    std::atomic<std::uint64_t> net_handle_atomic{0};
    NetstackStats stats_data{};
    std::shared_ptr<int> alive{std::make_shared<int>(1)};

    std::mutex dispatch_mu;
    PostFn post_to_tun;
    PostFn post_to_listener;
    UidResolverFn uid_resolver;
    std::vector<std::function<void()>> pending_cmds;

    struct UidCacheEntry {
        std::uint8_t proto{0};
        std::uint32_t src_ip{0};
        std::uint16_t src_port{0};
        std::uint32_t dst_ip{0};
        std::uint16_t dst_port{0};
        std::int32_t uid{-1};
        std::int64_t expires_ms{0};
    };
    static constexpr std::size_t kUidCacheCap = 256;
    static constexpr std::int64_t kUidCacheTtlMs = 30000;
    std::vector<UidCacheEntry> uid_cache;
    std::size_t uid_cache_next{0};

    std::int32_t lookup_flow_uid(const ParsedIpv4& p) noexcept;

    bool lwip_ready{false};
    netif direct_netif{};
    netif tun_tcp_netif{};
    tcp_pcb* dns53_lpcb{nullptr};
    tcp_pcb* direct_lpcb{nullptr};
    std::uint16_t direct_listen_port{0};

    std::vector<std::unique_ptr<DirectTcpFlow>> direct_tcp;
    std::vector<std::unique_ptr<DirectUdpFlow>> direct_udp;
    std::vector<std::unique_ptr<DirectIcmpFlow>> direct_icmp;
    std::vector<std::shared_ptr<LocalDnsTcpConn>> dns_tcp_conns;
    std::vector<std::shared_ptr<TunTcpStreamShared>> tun_streams;

    Impl(ports::NetstackConfig c, ports::IDecider& d, ports::IPacketSink& ts, ports::IPacketSink& vs,
         ports::IProtectFd& pf, ports::IMssClamper& mc, ports::IAsyncResolver& ar) noexcept;
    ~Impl() noexcept;

    bool init_lwip() noexcept;
    void teardown_lwip() noexcept;
    void teardown_tun_streams() noexcept;
    void init_direct_tcp_listener() noexcept;
    void drain_cmds() noexcept;
    void post_tun_task(std::function<void()> fn) noexcept;
    void post_listener_task(std::function<void()> fn) noexcept;

    void handle_local_udp_dns(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept;
    void handle_local_tcp_dns(std::span<const std::uint8_t> pkt) noexcept;
    void handle_direct_tcp(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept;
    void handle_direct_udp(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept;
    void handle_direct_icmp(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept;
    void poll_direct_sockets(bool force_nonblock_poll) noexcept;
    void prune_idle_udp_icmp(std::int64_t now_ms) noexcept;
    bool handle_udp_icmp_fd_event(int fd, bool readable) noexcept;
    void on_direct_fd_event(int fd, bool readable, bool writable, bool err) noexcept;
    void collect_direct_poll_fds(std::vector<PollFdEntry>& out) const noexcept;
    bool try_input_tun_tcp_from_vpn(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept;
    std::unique_ptr<ports::ITunnelStream> open_tun_tcp_stream(
        std::string_view ip, std::uint16_t port, ports::ITunnelStreamListener& listener) noexcept;
};

std::int64_t monotonic_ms_now() noexcept;
std::uint32_t ipv4_hdr_cksum(std::span<const std::uint8_t> hdr) noexcept;
std::uint16_t inet_l4_cksum(std::uint32_t src_ip, std::uint32_t dst_ip,
                            std::uint8_t proto, std::span<const std::uint8_t> l4) noexcept;

}  // namespace awgcore::netstack
