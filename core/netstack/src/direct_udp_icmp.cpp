#include "tun_bridge_priv.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace awgcore::netstack {
namespace {

constexpr std::int64_t kUdpIdleMs = 60000;
constexpr std::int64_t kIcmpIdleMs = 30000;

template <typename T>
void evict_oldest_flow(std::vector<std::unique_ptr<T>>& vec, std::uint32_t client_ip,
                       std::uint16_t cap, std::uint16_t client_cap, TunBridge::Impl* impl) noexcept {
    auto evict_one = [&](bool match_client) {
        std::size_t best = vec.size();
        for (std::size_t i = 0; i < vec.size(); ++i) {
            if (match_client && vec[i]->orig_src_ip != client_ip) continue;
            if (best == vec.size() || vec[i]->last_active_ms < vec[best]->last_active_ms) best = i;
        }
        if (best < vec.size()) {
            if (vec[best]->fd >= 0) ::close(vec[best]->fd);
            vec.erase(vec.begin() + static_cast<std::ptrdiff_t>(best));
            ++impl->stats_data.direct_evictions;
        }
    };
    std::size_t cnt = 0;
    for (const auto& x : vec) if (x->orig_src_ip == client_ip) ++cnt;
    if (client_cap > 0U && cnt >= client_cap) evict_one(true);
    if (cap > 0U && vec.size() >= cap) evict_one(false);
}

void fill_sa(sockaddr_in& sa, std::uint32_t ip_host, std::uint16_t port_host) noexcept {
    sa = {}; sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ip_host);
    sa.sin_port = htons(port_host);
}

}  // namespace

void TunBridge::Impl::handle_direct_udp(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept {
    DirectUdpFlow* flow = nullptr;
    for (const auto& u : direct_udp) {
        if (u && u->orig_src_ip == p.src_ip && u->orig_src_port == p.src_port &&
            u->orig_dst_ip == p.dst_ip && u->orig_dst_port == p.dst_port) { flow = u.get(); break; }
    }
    if (!flow) {
        evict_oldest_flow(direct_udp, p.src_ip, cfg.max_flows, cfg.max_per_client_flows, this);
        const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0 || !protect.protect_and_bind(fd, net_handle_atomic.load(std::memory_order_acquire))) {
            if (fd >= 0) ::close(fd);
            return;
        }
        sockaddr_in sa{}; fill_sa(sa, p.dst_ip, p.dst_port);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0) { ::close(fd); return; }
        auto nu = std::make_unique<DirectUdpFlow>(DirectUdpFlow{p.src_ip, p.src_port, p.dst_ip, p.dst_port, fd, monotonic_ms_now()});
        flow = nu.get();
        direct_udp.push_back(std::move(nu));
        ++stats_data.direct_udp_flows;
    }
    flow->last_active_ms = monotonic_ms_now();
    (void)::send(flow->fd, pkt.data() + p.payload_off, p.payload_len, MSG_NOSIGNAL);
}

void TunBridge::Impl::handle_direct_icmp(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept {
    if (p.payload_len < 8U || pkt[p.payload_off] != 8U) return;
    const std::uint16_t icmp_id = static_cast<std::uint16_t>((std::uint16_t{pkt[p.payload_off + 4U]} << 8U) | pkt[p.payload_off + 5U]);
    DirectIcmpFlow* flow = nullptr;
    for (const auto& ic : direct_icmp) {
        if (ic && ic->orig_src_ip == p.src_ip && ic->orig_dst_ip == p.dst_ip && ic->orig_id == icmp_id) { flow = ic.get(); break; }
    }
    if (!flow) {
        evict_oldest_flow(direct_icmp, p.src_ip, 64U, 16U, this);
        const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
        if (fd < 0) return;
        if (!protect.protect_and_bind(fd, net_handle_atomic.load(std::memory_order_acquire))) { ::close(fd); return; }
        auto ni = std::make_unique<DirectIcmpFlow>(DirectIcmpFlow{p.src_ip, p.dst_ip, icmp_id, fd, monotonic_ms_now()});
        flow = ni.get();
        direct_icmp.push_back(std::move(ni));
    }
    flow->last_active_ms = monotonic_ms_now();
    sockaddr_in sa{}; fill_sa(sa, p.dst_ip, 0U);
    if (::sendto(flow->fd, pkt.data() + p.payload_off, p.payload_len, 0, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) > 0) {
        ++stats_data.direct_icmp_echo;
    }
}

bool TunBridge::Impl::handle_udp_icmp_fd_event(int fd, bool readable) noexcept {
    if (!readable) return false;
    for (const auto& u : direct_udp) {
        if (!u || u->fd != fd) continue;
        std::uint8_t buf[2048];
        for (int k = 0; k < 8; ++k) {
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            u->last_active_ms = monotonic_ms_now();
            const auto rep = build_ipv4_udp(u->orig_dst_ip, u->orig_dst_port, u->orig_src_ip, u->orig_src_port, {buf, static_cast<std::size_t>(n)});
            if (!rep.empty()) (void)tun_sink.write_packet(rep);
        }
        return true;
    }
    for (const auto& ic : direct_icmp) {
        if (!ic || ic->fd != fd) continue;
        std::uint8_t buf[1500];
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n >= 8) {
            ic->last_active_ms = monotonic_ms_now();
            const auto rep = build_ipv4_icmp_echo(ic->orig_dst_ip, ic->orig_src_ip, ic->orig_id, {buf, static_cast<std::size_t>(n)});
            if (!rep.empty()) (void)tun_sink.write_packet(rep);
        }
        return true;
    }
    return false;
}

void TunBridge::Impl::prune_idle_udp_icmp(std::int64_t now_ms) noexcept {
    for (auto it = direct_udp.begin(); it != direct_udp.end();) {
        if (now_ms - (*it)->last_active_ms > kUdpIdleMs) { if ((*it)->fd >= 0) ::close((*it)->fd); it = direct_udp.erase(it); } else ++it;
    }
    for (auto it = direct_icmp.begin(); it != direct_icmp.end();) {
        if (now_ms - (*it)->last_active_ms > kIcmpIdleMs) { if ((*it)->fd >= 0) ::close((*it)->fd); it = direct_icmp.erase(it); } else ++it;
    }
}

}  // namespace awgcore::netstack
