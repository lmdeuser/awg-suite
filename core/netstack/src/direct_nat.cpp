#include "tun_bridge_priv.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include "lwip/pbuf.h"
#include "lwip/tcp.h"

namespace awgcore::netstack {
namespace {

constexpr std::size_t kMaxDirectBuf = 65536U;
constexpr std::int64_t kTcpIdleMs = 120000;

void close_tcp_flow(TunBridge::Impl* impl, DirectTcpFlow* f) noexcept {
    if (!f || f->closing) return;
    f->closing = true;
    if (f->pcb) {
        tcp_arg(f->pcb, nullptr); tcp_recv(f->pcb, nullptr); tcp_sent(f->pcb, nullptr); tcp_err(f->pcb, nullptr);
        tcp_abort(f->pcb);
        f->pcb_aborted = true;
        f->pcb = nullptr;
    }
    if (f->fd >= 0) { ::close(f->fd); f->fd = -1; }
    if (impl) {
        auto& v = impl->direct_tcp;
        v.erase(std::remove_if(v.begin(), v.end(), [f](const auto& p) { return p.get() == f; }), v.end());
    }
}

void pump_tcp_sock_to_lwip(TunBridge::Impl* impl, DirectTcpFlow* f) noexcept {
    if (!f || f->closing || !f->pcb) return;
    while (!f->to_lwip.empty()) {
        const u16_t snd = tcp_sndbuf(f->pcb);
        if (snd == 0U) break;
        const std::size_t n = std::min<std::size_t>(f->to_lwip.size(), snd);
        if (tcp_write(f->pcb, f->to_lwip.data(), static_cast<u16_t>(n), TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        f->to_lwip.erase(f->to_lwip.begin(), f->to_lwip.begin() + static_cast<std::ptrdiff_t>(n));
    }
    (void)tcp_output(f->pcb);
    if (f->to_lwip.empty() && f->sock_eof) {
        if (f->pcb_fin_rcvd && f->to_sock.empty()) {
            tcp_arg(f->pcb, nullptr); tcp_recv(f->pcb, nullptr); tcp_sent(f->pcb, nullptr); tcp_err(f->pcb, nullptr);
            if (tcp_close(f->pcb) != ERR_OK) { tcp_abort(f->pcb); f->pcb_aborted = true; }
            f->pcb = nullptr;
            close_tcp_flow(impl, f);
        } else if (!f->pcb_fin_sent) {
            f->pcb_fin_sent = true;
            (void)tcp_shutdown(f->pcb, 0, 1);
        }
    }
}

void release_pending_recved(DirectTcpFlow* f) noexcept {
    if (!f || f->closing || !f->pcb || f->pending_recved == 0U || f->to_sock.size() >= kMaxDirectBuf) return;
    while (f->pending_recved > 0U) {
        const u16_t step = static_cast<u16_t>(std::min<std::size_t>(f->pending_recved, 65535U));
        tcp_recved(f->pcb, step);
        f->pending_recved -= step;
    }
}

void pump_tcp_lwip_to_sock(TunBridge::Impl* impl, DirectTcpFlow* f) noexcept {
    if (!f || f->closing || f->fd < 0 || !f->sock_connected) return;
    while (!f->to_sock.empty()) {
        const ssize_t n = ::send(f->fd, f->to_sock.data(), f->to_sock.size(), MSG_NOSIGNAL);
        if (n > 0) {
            f->to_sock.erase(f->to_sock.begin(), f->to_sock.begin() + n);
            f->last_active_ms = monotonic_ms_now();
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        else { close_tcp_flow(impl, f); return; }
    }
    release_pending_recved(f);
    if (f->to_sock.empty() && f->pcb_fin_rcvd) {
        ::shutdown(f->fd, SHUT_WR);
        if (f->sock_eof && f->to_lwip.empty()) {
            if (f->pcb) {
                tcp_arg(f->pcb, nullptr); tcp_recv(f->pcb, nullptr); tcp_sent(f->pcb, nullptr); tcp_err(f->pcb, nullptr);
                if (tcp_close(f->pcb) != ERR_OK) { tcp_abort(f->pcb); f->pcb_aborted = true; }
                f->pcb = nullptr;
            }
            close_tcp_flow(impl, f);
        }
    }
}

err_t direct_tcp_recv(void* arg, tcp_pcb* tpcb, pbuf* p, err_t err) noexcept {
    auto* f = static_cast<DirectTcpFlow*>(arg);
    if (!f || err != ERR_OK) { if (p) pbuf_free(p); return ERR_OK; }
    if (!p) {
        f->pcb_fin_rcvd = true;
        if (f->to_sock.empty() && f->fd >= 0) {
            ::shutdown(f->fd, SHUT_WR);
            if (f->sock_eof && f->to_lwip.empty()) {
                tcp_arg(tpcb, nullptr); tcp_recv(tpcb, nullptr); tcp_sent(tpcb, nullptr); tcp_err(tpcb, nullptr);
                if (tcp_close(tpcb) != ERR_OK) { tcp_abort(tpcb); f->pcb_aborted = true; }
                f->pcb = nullptr;
                close_tcp_flow(nullptr, f);
            }
        }
        return f->pcb_aborted ? ERR_ABRT : ERR_OK;
    }
    const u16_t len = p->tot_len;
    if (f->to_sock.size() + len > 2U * kMaxDirectBuf) return ERR_MEM;
    const std::size_t prev = f->to_sock.size();
    f->to_sock.resize(prev + len);
    pbuf_copy_partial(p, f->to_sock.data() + prev, len, 0U);
    pbuf_free(p);
    f->pending_recved += len;
    f->last_active_ms = monotonic_ms_now();
    pump_tcp_lwip_to_sock(nullptr, f);
    release_pending_recved(f);
    return f->pcb_aborted ? ERR_ABRT : ERR_OK;
}

err_t direct_tcp_sent(void* arg, tcp_pcb*, u16_t) noexcept {
    auto* f = static_cast<DirectTcpFlow*>(arg);
    if (!f) return ERR_OK;
    pump_tcp_sock_to_lwip(nullptr, f);
    return f->pcb_aborted ? ERR_ABRT : ERR_OK;
}

void direct_tcp_err(void* arg, err_t) noexcept {
    auto* f = static_cast<DirectTcpFlow*>(arg);
    if (f) { f->pcb = nullptr; f->closing = true; if (f->fd >= 0) { ::close(f->fd); f->fd = -1; } }
}

err_t direct_tcp_accept(void* arg, tcp_pcb* newpcb, err_t err) noexcept {
    auto* impl = static_cast<TunBridge::Impl*>(arg);
    if (!impl || err != ERR_OK || !newpcb) return ERR_VAL;
    for (const auto& f : impl->direct_tcp) {
        if (f && !f->closing && f->nat_src_port == newpcb->remote_port && !f->pcb) {
            f->pcb = newpcb;
            tcp_arg(newpcb, f.get());
            tcp_recv(newpcb, &direct_tcp_recv);
            tcp_sent(newpcb, &direct_tcp_sent);
            tcp_err(newpcb, &direct_tcp_err);
            return ERR_OK;
        }
    }
    tcp_abort(newpcb);
    return ERR_ABRT;
}

void evict_oldest_tcp(TunBridge::Impl* impl, std::uint32_t client_ip) noexcept {
    auto& vec = impl->direct_tcp;
    vec.erase(std::remove_if(vec.begin(), vec.end(), [](const auto& p) { return !p || p->closing; }), vec.end());
    auto evict_one = [&](bool match_client) {
        std::size_t best = vec.size();
        for (std::size_t i = 0; i < vec.size(); ++i) {
            if (match_client && vec[i]->orig_src_ip != client_ip) continue;
            if (best == vec.size() || vec[i]->last_active_ms < vec[best]->last_active_ms) best = i;
        }
        if (best < vec.size()) { close_tcp_flow(impl, vec[best].get()); ++impl->stats_data.direct_evictions; }
    };
    std::size_t cnt = 0;
    for (const auto& x : vec) if (x->orig_src_ip == client_ip) ++cnt;
    if (impl->cfg.max_per_client_flows > 0U && cnt >= impl->cfg.max_per_client_flows) evict_one(true);
    if (impl->cfg.max_flows > 0U && vec.size() >= impl->cfg.max_flows) evict_one(false);
}

}  // namespace

void TunBridge::Impl::init_direct_tcp_listener() noexcept {
    if (direct_lpcb) tcp_accept(direct_lpcb, &direct_tcp_accept);
}

void TunBridge::Impl::handle_direct_tcp(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept {
    DirectTcpFlow* flow = nullptr;
    for (const auto& f : direct_tcp) {
        if (f && !f->closing && f->orig_src_ip == p.src_ip && f->orig_src_port == p.src_port &&
            f->orig_dst_ip == p.dst_ip && f->orig_dst_port == p.dst_port) { flow = f.get(); break; }
    }
    if (!flow) {
        if ((p.tcp_flags & 0x02U) == 0U || (p.tcp_flags & 0x04U) != 0U) {
            const auto rst = build_ipv4_tcp_rst(pkt, p);
            if (!rst.empty()) (void)tun_sink.write_packet(rst);
            return;
        }
        evict_oldest_tcp(this, p.src_ip);
        std::uint16_t nport = 0;
        for (std::uint16_t cand = 10000U; cand < 65000U; ++cand) {
            bool used = false;
            for (const auto& f : direct_tcp) if (f && f->nat_src_port == cand) { used = true; break; }
            if (!used) { nport = cand; break; }
        }
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (nport == 0U || fd < 0 || !protect.protect_and_bind(fd, net_handle_atomic.load(std::memory_order_acquire))) {
            if (fd >= 0) ::close(fd);
            const auto rst = build_ipv4_tcp_rst(pkt, p);
            if (!rst.empty()) (void)tun_sink.write_packet(rst);
            return;
        }
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(p.dst_ip); sa.sin_port = htons(p.dst_port);
        const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
        if (rc != 0 && errno != EINPROGRESS) {
            ::close(fd);
            const auto rst = build_ipv4_tcp_rst(pkt, p);
            if (!rst.empty()) (void)tun_sink.write_packet(rst);
            return;
        }
        auto nf = std::make_unique<DirectTcpFlow>();
        nf->orig_src_ip = p.src_ip; nf->orig_src_port = p.src_port;
        nf->orig_dst_ip = p.dst_ip; nf->orig_dst_port = p.dst_port;
        nf->nat_src_port = nport; nf->fd = fd; nf->sock_connected = (rc == 0);
        nf->last_active_ms = monotonic_ms_now();
        flow = nf.get();
        direct_tcp.push_back(std::move(nf));
        ++stats_data.direct_tcp_flows;
    }
    flow->last_active_ms = monotonic_ms_now();
    std::vector<std::uint8_t> nat_pkt(pkt.begin(), pkt.begin() + static_cast<std::ptrdiff_t>(p.total_len));
    (void)rewrite_ipv4_tcp_nat(nat_pkt, p.ihl, cfg.tun_ipv4_host, flow->nat_src_port, cfg.dns_ipv4_host, direct_listen_port);
    pbuf* pb = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(nat_pkt.size()), PBUF_RAM);
    if (!pb) return;
    pbuf_take(pb, nat_pkt.data(), static_cast<u16_t>(nat_pkt.size()));
    if (direct_netif.input(pb, &direct_netif) != ERR_OK) pbuf_free(pb);
}

void TunBridge::Impl::collect_direct_poll_fds(std::vector<PollFdEntry>& out) const noexcept {
    for (const auto& f : direct_tcp) {
        if (!f || f->closing || f->fd < 0) continue;
        const bool want_r = !f->sock_eof && f->to_lwip.size() < kMaxDirectBuf;
        const bool want_w = !f->sock_connected || !f->to_sock.empty();
        if (want_r || want_w) out.push_back({f->fd, want_r, want_w});
    }
    for (const auto& u : direct_udp) if (u && u->fd >= 0) out.push_back({u->fd, true, false});
    for (const auto& ic : direct_icmp) if (ic && ic->fd >= 0) out.push_back({ic->fd, true, false});
}

void TunBridge::Impl::on_direct_fd_event(int fd, bool readable, bool writable, bool err) noexcept {
    for (std::size_t i = 0; i < direct_tcp.size(); ++i) {
        DirectTcpFlow* f = direct_tcp[i].get();
        if (!f || f->fd != fd) continue;
        if (err) { close_tcp_flow(this, f); return; }
        if (writable && !f->sock_connected) {
            int so_err = 0; socklen_t sl = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) != 0 || so_err != 0) { close_tcp_flow(this, f); return; }
            f->sock_connected = true;
        }
        if (writable) pump_tcp_lwip_to_sock(this, f);
        if (i < direct_tcp.size() && direct_tcp[i].get() == f && readable && !f->closing && !f->sock_eof) {
            std::uint8_t buf[4096];
            while (f->to_lwip.size() < kMaxDirectBuf) {
                const ssize_t n = ::recv(fd, buf, std::min<std::size_t>(sizeof(buf), kMaxDirectBuf - f->to_lwip.size()), 0);
                if (n > 0) { f->to_lwip.insert(f->to_lwip.end(), buf, buf + n); f->last_active_ms = monotonic_ms_now(); }
                else if (n == 0) { f->sock_eof = true; break; }
                else if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                else { close_tcp_flow(this, f); return; }
            }
            pump_tcp_sock_to_lwip(this, f);
        }
        return;
    }
    (void)handle_udp_icmp_fd_event(fd, readable);
}

void TunBridge::Impl::poll_direct_sockets(bool force_nonblock_poll) noexcept {
    const std::int64_t now_ms = monotonic_ms_now();
    direct_tcp.erase(std::remove_if(direct_tcp.begin(), direct_tcp.end(), [](const auto& p) { return !p || p->closing; }), direct_tcp.end());
    std::vector<DirectTcpFlow*> expired_tcp;
    for (const auto& p : direct_tcp) {
        if (p && !p->closing && now_ms - p->last_active_ms > kTcpIdleMs) expired_tcp.push_back(p.get());
    }
    for (DirectTcpFlow* f : expired_tcp) close_tcp_flow(this, f);
    prune_idle_udp_icmp(now_ms);
    if (!force_nonblock_poll) return;
    std::vector<PollFdEntry> entries;
    collect_direct_poll_fds(entries);
    if (entries.empty()) return;
    std::vector<pollfd> pfds;
    pfds.reserve(entries.size());
    for (const auto& e : entries) {
        short ev = 0; if (e.want_read) ev |= POLLIN; if (e.want_write) ev |= POLLOUT;
        pfds.push_back({e.fd, ev, 0});
    }
    if (::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 0) > 0) {
        for (const auto& p : pfds) {
            if (p.revents != 0) on_direct_fd_event(p.fd, (p.revents & (POLLIN | POLLHUP)) != 0, (p.revents & POLLOUT) != 0, (p.revents & (POLLERR | POLLNVAL)) != 0);
        }
    }
}

}  // namespace awgcore::netstack
